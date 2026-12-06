package engine

// M1-T21: the billable-usage projection and the meter that compares it
// with the authoritative records. Outbox delivery is at-least-once; the
// projection counts an event once by event_id, so a replay after a failed
// projection update, notification or client acknowledgement never counts
// a committed operation twice. The meter never trusts the projection: it
// recomputes the counts from the records and reports the drift.

import (
	"context"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

// Usage measures.
const (
	MeasureOperationsCommitted  = "operations_committed"
	MeasureOperationsDispatched = "operations_dispatched"
)

// usageEvents maps delivered event types to the measure they count.
var usageEvents = map[string]string{
	"operation.committed":  MeasureOperationsCommitted,
	"operation.dispatched": MeasureOperationsDispatched,
}

// UsageSink is the outbox consumer a deployment runs: it records the
// receipt (like ReceiptSink) and, for the first delivery of an event only,
// counts it in the usage projection, in one transaction.
type UsageSink struct{ E *Engine }

// Deliver implements Sink.
func (s UsageSink) Deliver(ctx context.Context, ev Event) error {
	tx, err := s.E.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var deliveries int
	if err := tx.QueryRow(ctx, `INSERT INTO steelmatter.event_receipts (event_id, tenant_id, event_type, aggregate_id, first_received_at, deliveries)
		VALUES ($1, $2, $3, $4, clock_timestamp(), 1)
		ON CONFLICT (event_id) DO UPDATE SET deliveries = steelmatter.event_receipts.deliveries + 1
		RETURNING deliveries`, ev.EventID, ev.Tenant, ev.Type, ev.AggregateID).Scan(&deliveries); err != nil {
		return err
	}
	if measure, ok := usageEvents[ev.Type]; ok && deliveries == 1 {
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.usage_projection (tenant_id, measure, count, updated_at) VALUES ($1, $2, 1, clock_timestamp())
			ON CONFLICT (tenant_id, measure) DO UPDATE SET count = steelmatter.usage_projection.count + 1, updated_at = clock_timestamp()`, ev.Tenant, measure); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// authoritativeUsage counts the measures from the records: committed
// operations are the synthetic admissions plus the dispatches the
// destination confirmed (the facts the operation.committed event is
// emitted from); dispatched operations are the R1 dispatch rows.
const authoritativeUsage = `SELECT tenant_id, $1::text, count(*) FROM (SELECT tenant_id FROM steelmatter.operations
		UNION ALL SELECT tenant_id FROM steelmatter.dispatches WHERE status = 'COMMITTED') c GROUP BY tenant_id
	UNION ALL SELECT tenant_id, $2::text, count(*) FROM steelmatter.dispatches GROUP BY tenant_id`

// RebuildUsageProjection rewrites the projection in place with the counts
// computed from the authoritative records, in one transaction: measures
// the records no longer show are set to 0, never deleted (the executor
// deletes nothing). Replays delivered after the rebuild are still
// deduplicated by event_id.
func (e *Engine) RebuildUsageProjection(ctx context.Context) (int, error) {
	n := 0
	err := e.inTx(ctx, "", func(tx pgx.Tx) error {
		n = 0
		if _, err := tx.Exec(ctx, `UPDATE steelmatter.usage_projection p SET count = 0, updated_at = clock_timestamp()
			WHERE NOT EXISTS (SELECT 1 FROM (`+authoritativeUsage+`) AS a(tenant_id, measure, count) WHERE a.tenant_id = p.tenant_id AND a.measure = p.measure)`,
			MeasureOperationsCommitted, MeasureOperationsDispatched); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO steelmatter.usage_projection (tenant_id, measure, count, updated_at)
			SELECT tenant_id, measure, count, clock_timestamp() FROM (`+authoritativeUsage+`) AS a(tenant_id, measure, count)
			ON CONFLICT (tenant_id, measure) DO UPDATE SET count = EXCLUDED.count, updated_at = EXCLUDED.updated_at`,
			MeasureOperationsCommitted, MeasureOperationsDispatched)
		if err != nil {
			return err
		}
		n = int(tag.RowsAffected())
		return nil
	})
	return n, err
}

// MeterLine is one tenant's measure as projected and as the records say.
type MeterLine struct {
	TenantID      string `json:"tenant_id"`
	Measure       string `json:"measure"`
	Projected     int64  `json:"projected"`
	Authoritative int64  `json:"authoritative"`
	Drift         int64  `json:"drift"` // projected - authoritative
}

// MeterReport compares the usage projection with the authoritative records.
type MeterReport struct {
	GeneratedAt string      `json:"generated_at"`
	Status      string      `json:"status"` // CONSISTENT or DRIFT
	Undelivered int64       `json:"undelivered_events"`
	Lines       []MeterLine `json:"lines"`
}

// Meter recomputes every measure from the records and compares it with the
// projection. Undelivered outbox events explain a projection that is
// behind; any other difference is drift an operator must investigate
// before the projection is billed.
func (e *Engine) Meter(ctx context.Context) (*MeterReport, error) {
	r := &MeterReport{Status: "CONSISTENT", Lines: []MeterLine{}}
	type key struct{ tenant, measure string }
	lines := map[key]*MeterLine{}
	get := func(k key) *MeterLine {
		if l, ok := lines[k]; ok {
			return l
		}
		l := &MeterLine{TenantID: k.tenant, Measure: k.measure}
		lines[k] = l
		return l
	}
	rows, err := e.Pool.Query(ctx, authoritativeUsage, MeasureOperationsCommitted, MeasureOperationsDispatched)
	if err != nil {
		return nil, unavailable(err)
	}
	for rows.Next() {
		var k key
		var n int64
		if err := rows.Scan(&k.tenant, &k.measure, &n); err != nil {
			rows.Close()
			return nil, err
		}
		get(k).Authoritative = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = e.Pool.Query(ctx, `SELECT tenant_id, measure, count FROM steelmatter.usage_projection`)
	if err != nil {
		return nil, unavailable(err)
	}
	for rows.Next() {
		var k key
		var n int64
		if err := rows.Scan(&k.tenant, &k.measure, &n); err != nil {
			rows.Close()
			return nil, err
		}
		get(k).Projected = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := e.Pool.QueryRow(ctx, `SELECT count(*) FROM steelmatter.outbox WHERE delivered_at IS NULL`).Scan(&r.Undelivered); err != nil {
		return nil, unavailable(err)
	}
	for _, l := range lines {
		l.Drift = l.Projected - l.Authoritative
		if l.Drift != 0 {
			r.Status = "DRIFT"
		}
		r.Lines = append(r.Lines, *l)
	}
	sort.Slice(r.Lines, func(i, j int) bool {
		if r.Lines[i].TenantID != r.Lines[j].TenantID {
			return r.Lines[i].TenantID < r.Lines[j].TenantID
		}
		return r.Lines[i].Measure < r.Lines[j].Measure
	})
	r.GeneratedAt = ts(time.Now())
	return r, nil
}
