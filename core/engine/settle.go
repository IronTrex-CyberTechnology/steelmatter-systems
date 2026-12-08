package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/actionkind"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/anchor"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/failpoint"
)

// Settle advances one dispatched R1 operation by one connector round trip
// and records what the destination proved (lookup-first recovery):
//
//   - PENDING: execute the stored action with the same op_ref.
//   - UNRESOLVED: lookup; if the order is not found now, fence.
//   - COMMITTED, FENCED, MISMATCH: final here; returned unchanged.
//
// Allowance moves (D2, decided 28 Oct 2026):
//
//   - unresolved -> committed only when the destination returns a confirmed
//     order whose details match the approved action (CREATED, EXISTS, FOUND);
//   - unresolved -> available only when the destination proves no order:
//     FENCED or a structured module refusal, with the permanent block
//     committed and no earlier create attempt (28 Oct 2026);
//   - a block over an earlier create attempt is HELD: the earlier outcome is
//     not established (an old backup may have erased a real order), so
//     blocking future attempts alone cannot release it (D5 v3 case 1);
//   - everything else (UNKNOWN, NOT_FOUND_NOW alone, UNAVAILABLE, restore
//     suspected, a differing order) leaves the amount held.
//
// A committed operation is never fenced: Settle only fences UNRESOLVED ones
// (D5 rule 7). Settle is safe to call concurrently; the first transaction to
// record a transition wins and the others return the stored state.
func (e *Engine) Settle(ctx context.Context, tenant, opRef string, c connector.Connector) (*DispatchResult, error) {
	r, _, err := e.settle(ctx, tenant, opRef, c)
	return r, err
}

// settle is Settle that also reports whether this call recorded the
// transition (false when the operation was already final or another settler
// recorded it first), so concurrent reconciliations report only their own
// work (R1-P4-DEF-01).
func (e *Engine) settle(ctx context.Context, tenant, opRef string, c connector.Connector) (*DispatchResult, bool, error) {
	if e.Cfg.RequireRecoveryAnchor && e.Anchor == nil {
		return nil, false, fault("SERVICE_UNAVAILABLE", "recovery anchor is required")
	}
	d, err := e.loadDispatchForSettle(ctx, tenant, opRef)
	if err != nil {
		return nil, false, err
	}
	if d == nil {
		return nil, false, fault("NOT_FOUND", "operation not found")
	}
	if d.status != DispatchPending && d.status != DispatchUnresolved { // COMMITTED, FENCED, MISMATCH, HELD
		r, err := e.GetDispatch(ctx, tenant, opRef)
		return r, false, err
	}
	// Worker leases (Module 1 B08): with leases enabled, a worker that does
	// not hold the operation's partitions sends nothing, not even a fence.
	if d.lease, err = e.holdLease(ctx, tenant, d.mandateID, opRef, leaseSettle); err != nil {
		return nil, false, err
	}
	// With the anchor: while writes are off (restore detected, or this
	// engine's generation is old, or the anchor cannot be read) nothing new
	// is created; a PENDING operation goes to lookup and fence instead, and
	// the fence skips the sequence gate because the restore is being
	// reconciled (sm_create still checks BLOCK whatever the sequence).
	writes := true
	if e.Anchor != nil {
		on, _, werr := e.writesOn(ctx)
		writes = werr == nil && on
		if writes && e.checkAnchorClock(ctx) != nil {
			writes = false // never create while the clocks cannot be trusted; look up and fence only
		}
		if writes {
			if d.minSeq, err = e.Anchor.ExpectedMinSeq(ctx, d.companyRef); err != nil {
				return nil, false, dependency("recovery anchor", err)
			}
		}
	}
	// D4 (R1-DEF-01): once the mandate is revoked, or its control epoch has
	// moved since dispatch, a PENDING operation is treated as sent: lookup
	// and fence only. Nothing new is ever created after a revoke.
	// M1-T23: a retired route settles by observation only, like an
	// observe-only deployment: lookup, never create, never fence.
	retired, err := e.routeRetired(ctx)
	if err != nil {
		return nil, false, err
	}
	observeOnly := e.Cfg.ObserveOnly || retired
	if d.status == DispatchPending && writes && d.mandateLive && !observeOnly && d.m.LocationRevision != nil {
		// An unverified recovery permits readback. A missing observation
		// leaves the reservation pending and does not authorize a send.
		observeOnly = e.checkRecoveryWrite(ctx, nil, tenant) != nil
	}
	var res connector.Result
	// Never send an action without its delivery address revision: the
	// destination could not check the address (29 Oct 2026).
	// A PENDING operation whose send already started (its sender died or
	// failed before recording the reply) may be at the destination: it is
	// reconciled by lookup on its op_ref, never sent again (RT-QA-F01).
	send := d.status == DispatchPending && !d.sendStarted && writes && d.mandateLive && !observeOnly && d.m.LocationRevision != nil
	// Wave 2 last-write guard (lastWriteGuard). Under a drift policy an
	// operation whose send may already have left is never sent again: it is
	// reconciled by lookup on its op_ref below, and fenced only on proof of
	// nothing.
	guarded := send && e.drift != nil && e.drift.covers(d)
	if guarded {
		if send, err = e.drift.prepare(ctx, e, d); err != nil {
			return nil, false, err
		}
		if !send && d.sendRaced {
			// Another settler's request for this op_ref may be on the wire:
			// at most one leaves, and this settle sends and fences nothing.
			r, gerr := e.GetDispatch(ctx, tenant, opRef)
			return r, false, gerr
		}
		guarded = send
	}
	if send {
		// The liveness read above is unlocked and several round trips old by
		// now (lease, anchor state, anchor clock, sequence, retirement). A
		// fence, a session freeze, a revoke or an epoch change may have
		// committed in between and listed this operation as admitted but
		// unsent. Recheck under the mandate lock, immediately before the
		// send: a queued write is stopped, not sent late.
		if err := failpoint.Inject(ctx, failpoint.SettleBeforeSend); err != nil {
			return nil, false, err
		}
		if guarded {
			// Source reads: bounded, cancellable, no database lock held. A
			// refusal is the fault Settle reports; nothing is sent.
			if err := e.drift.check(ctx, e, d, c); err != nil {
				return nil, false, err
			}
		}
		if send, err = e.sendStillPermitted(ctx, d); err != nil {
			return nil, false, err
		}
		if !send && d.sendRaced {
			// Another settler holds the send: at most one request leaves,
			// and its outcome is reconciled by op_ref, not repeated here.
			r, gerr := e.GetDispatch(ctx, tenant, opRef)
			return r, false, gerr
		}
		if guarded {
			// A velocity refusal in the final transaction, or readings that
			// aged past their limit during it, stop the send here.
			if err := e.drift.settled(ctx, e, d, c, send); err != nil {
				return nil, false, err
			}
		}
	}
	if send {
		res, err = c.Execute(ctx, d.connectorAction())
	} else {
		res, err = c.Lookup(ctx, opRef)
		if err == nil && res.Outcome == connector.NotFoundNow {
			if observeOnly {
				// Observe-only never writes to the destination, not even a
				// fence (30 Oct 2026): the amount stays held until a
				// deployment with write authority fences it.
				r, gerr := e.GetDispatch(ctx, tenant, opRef)
				return r, false, gerr
			}
			if d.status == DispatchPending && d.sendStarted && d.sendAge < e.sendGrace() {
				// Another settler's create may still be on the wire: a fence
				// now would cancel an authorised action that is about to
				// arrive. Report the stored state; the sender records its
				// reply, or a later settle fences once the send is stale.
				r, gerr := e.GetDispatch(ctx, tenant, opRef)
				return r, false, gerr
			}
			res, err = c.Fence(ctx, opRef, d.minSeq)
		}
	}
	if err != nil {
		return nil, false, dependency("destination", err)
	}
	if res.OpRef != "" && res.OpRef != opRef {
		return nil, false, fmt.Errorf("connector answered for %s, asked for %s", res.OpRef, opRef)
	}
	if err := failpoint.Inject(ctx, failpoint.SettleBeforeRecord); err != nil {
		return nil, false, err
	}
	if res, err = e.checkProofOfNoOrder(ctx, d, res); err != nil {
		return nil, false, err
	}
	changed, err := e.recordOutcome(ctx, d, res)
	if err != nil {
		return nil, false, err
	}
	r, err := e.GetDispatch(ctx, tenant, opRef)
	return r, changed, err
}

type dispatchRow struct {
	tenant, opRef, mandateID, companyRef, permitDigest, status string
	amount, destSeq, minSeq                                    int64
	// action is the purchase action (zero for another kind); m is the
	// kind-aware view of the stored action.
	action contract.Action
	m      *material
	// repairRef is set while a confirmed repair settles the row.
	repairRef   string
	mandateLive bool // mandate ACTIVE, unexpired, at the dispatch's control epoch
	// queuedUnsent: the row still carries the marker it was admitted with,
	// so this engine has never started a send for it (see OutcomeQueued).
	queuedUnsent bool
	// parkedBlocked: the destination journal shows the reference blocked
	// with no create attempt, on a route that does not release on that
	// automatically: the operation is parked HELD (see checkProofOfNoOrder).
	parkedBlocked bool
	// releasedAsUnsent: the release this settle is about to record rests on
	// queuedUnsent, and is rechecked under the row lock.
	releasedAsUnsent bool
	// lease is the worker-lease fencing token this settle runs under (nil
	// in the single-writer topology).
	lease any
	// discrepancy is the typed reason recordOutcome forced MISMATCH on an
	// outcome the kind's comparator matched ("" otherwise). attemptRecorder
	// reads it.
	discrepancy string
	// lastWrite is the last-write guard's state for this settle (nil
	// without a guard).
	lastWrite any
	// sendRaced: another settler started this operation's send first; this
	// settle sends nothing and reports the stored state.
	sendRaced bool
	// sendStarted: the row carries OutcomeSendStarted, so a send may have
	// left; the operation is reconciled by lookup, never sent again.
	sendStarted bool
	// sendAge is how long ago the row last changed (for a started send,
	// when the send started).
	sendAge time.Duration
}

// DefaultSendGrace is Config.SendGrace when unset: longer than any
// connector's request timeout.
const DefaultSendGrace = 2 * time.Minute

func (e *Engine) sendGrace() time.Duration {
	if e.Cfg.SendGrace > 0 {
		return e.Cfg.SendGrace
	}
	return DefaultSendGrace
}

// lastWriteGuard is the Wave 2 last-write-path guard: operator-named
// read-only sources rechecked, and spend velocity reserved, immediately
// before the destination write (drift.go, installed with UseDriftGuard
// where the build carries it). A nil guard, or one that does not cover the
// operation, leaves settlement exactly as it was. No method ever writes to
// the destination, and none makes a network call while a lock is held.
type lastWriteGuard interface {
	// covers reports whether the guard's policy covers the operation.
	covers(d *dispatchRow) bool
	// prepare loads the guard's view of a covered PENDING operation and
	// reports whether it may be sent at all; false reconciles it by lookup
	// on its op_ref, because a send may already have left.
	prepare(ctx context.Context, e *Engine, d *dispatchRow) (bool, error)
	// check runs before the final transaction with no lock held (source
	// reads may use sockets); a refusal is the fault Settle returns.
	check(ctx context.Context, e *Engine, d *dispatchRow, c connector.Connector) error
	// reserve runs inside the final transaction, after the mandate lock,
	// fence and freeze checks and before the send marker; refused marks
	// nothing and is reported by settled.
	reserve(ctx context.Context, e *Engine, tx pgx.Tx, d *dispatchRow, actor string) (refused bool, err error)
	// settled runs after the final transaction and before the connector
	// call; a refusal is the fault Settle returns.
	settled(ctx context.Context, e *Engine, d *dispatchRow, c connector.Connector, permitted bool) error
}

// chargeNotEstablished marks an attempt whose destination record matched
// the action but did not establish the final charge (or contradicted the
// charge the witness holds): the exposure stays held.
const chargeNotEstablished = "FINAL_CHARGE_NOT_ESTABLISHED"

// checkProofOfNoOrder (R1-DEF-09): the destination's reply alone never
// releases money. When a reply claims FENCED or a refusal with the block
// committed and no earlier create, the engine reads the anchor's destination
// stream itself (written by the module's own identity, outside the
// connector's reply path) before releasing:
//
//   - a CREATE_INTENT or CREATE_DONE for this op_ref means a create was
//     attempted: the operation is HELD, never released;
//   - no BLOCK record means the claimed block is not proven: the operation
//     stays UNRESOLVED and the fence is retried;
//   - an unreadable anchor is not proof either: UNRESOLVED.
//
// Without an anchor (R0-style deployments and stub tests) the reply flags
// are used as before; R1 with a real connector always has an anchor.
func (e *Engine) checkProofOfNoOrder(ctx context.Context, d *dispatchRow, r connector.Result) (connector.Result, error) {
	if !r.ProvesNoOrder() {
		return r, nil
	}
	// A route that cannot prove the absence of an effect (its lookup may lag
	// a write the provider already accepted) never releases on the
	// destination's word. The exception needs none of the provider's word:
	// an operation this engine has provably never sent has no write to lag.
	// It is released on the engine's own marker together with the
	// destination's committed block, both rechecked below and at recording.
	unsent := d.queuedUnsent && e.Anchor != nil && !routeProvesNoEffect(d.m.Kind)
	if (!routeProvesNoEffect(d.m.Kind) && !unsent) || (e.Anchor == nil && d.m.Kind != actionkind.PurchaseOrderIssue) {
		r.BlockCommitted = nil
		r.Reason = "the action route does not establish independent proof of no effect"
		// Nothing is released here. But when the destination's own journal
		// in the recovery anchor shows the reference permanently blocked
		// with no create attempt, nothing further can happen at the
		// destination either, and polling for ever would keep the operation
		// open and the installation closed to new work. The operation is
		// parked HELD with its whole hold: an operator records the finding
		// and the three-person repair decides it on fresh machine proof.
		if e.Anchor != nil && !routeProvesNoEffect(d.m.Kind) {
			if p, err := e.Anchor.ProofFor(ctx, d.companyRef, d.opRef); err == nil && p.Blocked && !p.CreateIntent && p.CreateDone == nil {
				d.parkedBlocked = true
				r.Reason = ParkedBlockedReason
			}
		}
		return r, nil
	}
	d.releasedAsUnsent = unsent
	if e.Anchor == nil {
		return r, nil
	}
	p, err := e.Anchor.ProofFor(ctx, d.companyRef, d.opRef)
	switch {
	case err != nil:
		r.BlockCommitted = nil
		r.Reason = "anchor proof unreadable: " + err.Error()
	case p.CreateIntent || p.CreateDone != nil:
		yes := true
		r.PriorCreate = &yes
		r.Reason = "anchor records a create attempt; the reply claimed none"
	case !p.Blocked:
		r.BlockCommitted = nil
		r.Reason = "anchor has no BLOCK record for the claimed fence"
	}
	return r, nil
}

// sendStillPermitted is the final check before a queued (PENDING) operation
// is sent to the destination. It takes the mandate row FOR SHARE, which
// serialises with everything that stops unsent work under the same row
// FOR UPDATE (an admission fence, a mandate or grant revocation, an epoch
// change), and rereads the host session under a share lock that serialises
// with a freeze. Containment that committed before this point stops the
// send; containment that commits after it finds the operation in flight and
// reconciles it by lookup. What remains is the instant between this
// transaction's commit and the connector call: the destination write is
// still at most one, and is settled by lookup under the same op_ref.
func (e *Engine) sendStillPermitted(ctx context.Context, d *dispatchRow) (bool, error) {
	if live, err := e.grantLiveFor(ctx, d.tenant, d.opRef, d.m.Kind); err != nil || !live {
		return false, classify(err)
	}
	permitted := false
	err := pgx.BeginTxFunc(ctx, e.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		m, err := lockMandate(ctx, tx, d.tenant, d.mandateID, "FOR SHARE")
		if err != nil {
			return err
		}
		var status, actor, source string
		var epoch int64
		if err := tx.QueryRow(ctx, `SELECT d.status, d.control_epoch, i.actor_id, i.source_system FROM steelmatter.dispatches d
			JOIN steelmatter.instructions i ON i.tenant_id = d.tenant_id AND i.instruction_id = d.instruction_id
			WHERE d.tenant_id = $1 AND d.op_ref = $2`, d.tenant, d.opRef).Scan(&status, &epoch, &actor, &source); err != nil {
			return err
		}
		if status != DispatchPending || m.usable() != nil || m.Epoch != epoch {
			return nil
		}
		fenceID, err := activeSendFence(ctx, tx, d.tenant, actor, d.mandateID, source, e.Cfg.Audience)
		if err != nil || fenceID != "" {
			return err
		}
		if sessionControl != nil {
			frozen, err := sessionControl.frozenOperation(ctx, tx, d.tenant, d.opRef)
			if err != nil || frozen {
				return err
			}
		}
		// Wave 2: the atomic velocity reservation, under the tenant's velocity
		// lock, in this transaction (lastWriteGuard.reserve). A refusal marks
		// nothing.
		guarded := e.drift != nil && e.drift.covers(d)
		if guarded {
			if refused, err := e.drift.reserve(ctx, e, tx, d, actor); err != nil || refused {
				return err
			}
		}
		// The send is about to start: say so durably, before the connector is
		// called. From here on the row no longer proves "never sent". The
		// update takes the row lock, so it serialises with a settler that is
		// recording a release of the same operation as unsent.
		// Exactly one settler starts the send, on every route: a concurrent
		// settler of the same operation finds the marker set and stops here
		// (RT-QA-F01; before, only a drift policy made this exclusive).
		marker := `UPDATE steelmatter.dispatches SET last_outcome = $3, updated_at = clock_timestamp()
			WHERE tenant_id = $1 AND op_ref = $2 AND status = $4 AND COALESCE(last_outcome, '') <> $3`
		tag, err := tx.Exec(ctx, marker, d.tenant, d.opRef, OutcomeSendStarted, DispatchPending)
		if err != nil {
			return err
		}
		permitted = tag.RowsAffected() == 1
		d.sendRaced = !permitted
		return nil
	})
	return permitted, classify(err)
}

// A dispatch row is admitted with last_outcome OutcomeQueued. The final
// pre-send check replaces it with OutcomeSendStarted in a committed
// transaction before the connector is called, and an operation that leaves
// PENDING without a send keeps OutcomeQueued. So a queued request stays
// distinguishable from one that may already have been sent: a row that
// still says OutcomeQueued has provably never been sent by this engine. A
// row written by a release that predates the marker has NULL there and is
// never treated as unsent.
//
// The marker is evidence only in the database that wrote it. A restored
// engine database shows OutcomeQueued for an operation that was sent after
// the backup was taken, so reconciliation of a restore replaces the marker
// on every open operation with OutcomeRestored, which proves nothing.
const (
	OutcomeQueued      = "QUEUED"
	OutcomeSendStarted = "SEND_STARTED"
	OutcomeRestored    = "MARKER_RESTORED_FROM_BACKUP"
)

// ParkedBlockedReason is recorded when an operation is parked HELD because
// the destination journal shows it blocked with no create attempt and its
// route does not release on that without the operator repair process.
const ParkedBlockedReason = "blocked at the destination with no create attempt journalled; this route releases only through the operator repair process"

func (e *Engine) loadDispatchForSettle(ctx context.Context, tenant, opRef string) (*dispatchRow, error) {
	d := dispatchRow{tenant: tenant, opRef: opRef}
	var canonical []byte
	var mandateKind string
	var sendAgeSeconds float64
	err := e.Pool.QueryRow(ctx, `SELECT d.mandate_id, d.company_ref, d.permit_digest, d.status, d.amount_minor, COALESCE(d.destination_seq, 0), d.action_canonical,
		m.status = 'ACTIVE' AND m.control_epoch = d.control_epoch AND clock_timestamp() < m.expires_at,
		convert_from(m.payload_canonical, 'UTF8')::jsonb->>'operation', COALESCE(d.last_outcome, '') = $3, COALESCE(d.last_outcome, '') = $4,
		EXTRACT(EPOCH FROM clock_timestamp() - d.updated_at)::float8
		FROM steelmatter.dispatches d JOIN steelmatter.mandates m ON m.tenant_id = d.tenant_id AND m.mandate_id = d.mandate_id
		WHERE d.tenant_id = $1 AND d.op_ref = $2`, tenant, opRef, OutcomeQueued, OutcomeSendStarted).
		Scan(&d.mandateID, &d.companyRef, &d.permitDigest, &d.status, &d.amount, &d.destSeq, &canonical, &d.mandateLive, &mandateKind, &d.queuedUnsent, &d.sendStarted, &sendAgeSeconds)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, classify(err)
	}
	d.sendAge = time.Duration(sendAgeSeconds * float64(time.Second))
	if err := d.load(canonical); err != nil {
		return nil, fmt.Errorf("dispatch %s: %w", opRef, err)
	}
	// Module 1 §5C: a revoked or expired grant lineage is treated like a
	// revoked mandate: lookup and fence only, never a new send.
	d.mandateLive = d.mandateLive && d.m.Kind == mandateKind
	if d.mandateLive && d.status == DispatchPending {
		live, err := e.grantLiveFor(ctx, tenant, opRef, d.m.Kind)
		if err != nil {
			return nil, err
		}
		d.mandateLive = d.mandateLive && live
	}
	// Module 2 containment: an effective fence over the actor, mandate,
	// source or audience stops previously unsent work the same way.
	if d.mandateLive && d.status == DispatchPending {
		var actor, source string
		if err := e.Pool.QueryRow(ctx, `SELECT i.actor_id, i.source_system FROM steelmatter.dispatches d JOIN steelmatter.instructions i ON i.tenant_id = d.tenant_id AND i.instruction_id = d.instruction_id
			WHERE d.tenant_id = $1 AND d.op_ref = $2`, tenant, opRef).Scan(&actor, &source); err != nil {
			return nil, classify(err)
		}
		fenceID, err := activeSendFence(ctx, e.Pool, tenant, actor, d.mandateID, source, e.Cfg.Audience)
		if err != nil {
			return nil, classify(err)
		}
		if isRecoveryHold(fenceID) {
			// A handoff that would have been sent is refused and counted.
			e.countRefusedByHold(ctx, tenant, fenceID, "handoff")
		}
		d.mandateLive = d.mandateLive && fenceID == ""
	}
	// Qualification Envelope: the handoff is rechecked against the current
	// head, revocations and observation, under the generation the admission
	// was bound to. A refusal stops the send; the exposure stays held.
	if d.mandateLive && d.status == DispatchPending {
		ok, err := e.envelopeHandoff(ctx, tenant, d.mandateID, opRef)
		if err != nil {
			return nil, err
		}
		d.mandateLive = d.mandateLive && ok
		if !ok {
			// The route's qualification is withdrawn or cannot be shown
			// current. The exposure stays held: nothing is released on this
			// engine's own marker while the route is paused.
			d.queuedUnsent = false
		}
	}
	// A frozen host session stops its previously unsent work the same way.
	if d.mandateLive && d.status == DispatchPending && sessionControl != nil {
		frozen, err := sessionControl.frozenOperation(ctx, e.Pool, tenant, opRef)
		if err != nil {
			return nil, classify(err)
		}
		d.mandateLive = d.mandateLive && !frozen
	}
	return &d, nil
}

// load parses the stored action of any kind.
func (d *dispatchRow) load(canonical []byte) error {
	m, err := parseMaterial(canonical)
	if err != nil {
		return err
	}
	d.m = m
	if m.Purchase != nil {
		d.action = *m.Purchase
	}
	return nil
}

func (d *dispatchRow) connectorAction() connector.Action {
	return d.m.connectorAction(d.opRef, d.companyRef, d.permitDigest, d.minSeq)
}

// outcomeMatches reports whether a destination record is the established,
// matching outcome of this dispatch, by the action's kind.
func (d *dispatchRow) outcomeMatches(o *connector.Order) bool {
	return d.m.matches(d.companyRef, d.permitDigest, o)
}

// toConnectorAction maps the stored, authorised action to the canonical
// action the connector sends (D1 v1.2). Nothing caller-supplied is added.
func toConnectorAction(opRef, companyRef, permitDigest string, a *contract.Action, expectedMinSeq int64) connector.Action {
	return connector.Action{OpRef: opRef, ActionRevision: a.ActionRevision, CompanyRef: companyRef,
		DeliveryRef: a.DeliveryID, SupplierRef: a.SupplierID,
		SupplierRevision: a.SupplierRevision, Lines: connectorLines(a.Lines), AmountMinor: a.AmountMinor, Currency: a.Currency,
		PermitDigest: permitDigest, ExpectedMinSeq: expectedMinSeq,
		// D1 v1.4: sent exactly as authorised; absent stays absent.
		AmountUntaxedMinor: a.AmountUntaxedMinor, TaxMinor: a.TaxMinor, DeliveryRevision: a.DeliveryRevision}
}

func connectorLines(in []contract.Line) []connector.Line {
	lines := make([]connector.Line, len(in))
	for i, l := range in {
		lines[i] = connector.Line{ItemRef: l.ItemID, Quantity: l.Quantity, UnitPriceMinor: l.UnitPriceMinor, UnitRef: l.UnitID,
			TaxRefs: append([]string(nil), l.TaxIDs...)}
	}
	return lines
}

// matches reports whether a destination order is a confirmed order with
// exactly the approved details (D1 decision: success only when the
// destination confirms the order and its details match).
func (d *dispatchRow) matches(o *connector.Order) bool {
	if o == nil || o.State != connector.StateConfirmed || o.CompanyRef != d.companyRef || o.DeliveryRef != d.action.DeliveryID ||
		o.AmountMinor != d.action.AmountMinor || o.SupplierRevision != d.action.SupplierRevision ||
		o.Currency != d.action.Currency || o.PermitDigest != d.permitDigest || o.SupplierRef != d.action.SupplierID ||
		len(o.Lines) != len(d.action.Lines) {
		return false
	}
	// D1 v1.4: units, taxes, the untaxed amount, the tax and the delivery
	// address revision must match too, whenever the action authorised them.
	if a := d.action; (a.AmountUntaxedMinor != nil && (o.AmountUntaxedMinor != *a.AmountUntaxedMinor || a.TaxMinor == nil || o.TaxMinor != *a.TaxMinor)) ||
		(a.DeliveryRevision != nil && o.DeliveryRevision != *a.DeliveryRevision) {
		return false
	}
	for i, l := range connectorLines(d.action.Lines) {
		if !l.Equal(o.Lines[i]) {
			return false
		}
	}
	return true
}

// ConflictReasonDuplicateRows marks a destination that holds more than one
// row for an op_ref (M1-T15).
const ConflictReasonDuplicateRows = "DUPLICATE_ROWS"

// next decides the new status and allowance move for a destination result.
func (d *dispatchRow) next(r connector.Result) (status, event string) {
	switch {
	case len(r.Duplicates) > 0 && (r.Destination != nil || r.CreateDone || r.Outcome == connector.Created || r.Outcome == connector.Exists ||
		r.Outcome == connector.Found || r.Outcome == connector.Mismatch):
		// More than one destination row carries this op_ref: no row is
		// selected as the outcome; every row is preserved (M1-T15).
		return DispatchMismatch, "operation.mismatch"
	case r.CreateDone && r.Destination != nil:
		// The destination's CREATE_DONE record establishes the earlier
		// create, even when a restore erased the order (D5 v3 case E).
		if d.outcomeMatches(r.Destination) {
			return DispatchCommitted, "operation.committed"
		}
		return DispatchMismatch, "operation.mismatch"
	case r.Outcome == connector.Created || r.Outcome == connector.Exists || r.Outcome == connector.Found:
		if d.outcomeMatches(r.Destination) {
			return DispatchCommitted, "operation.committed"
		}
		if d.m.pending(d.companyRef, d.permitDigest, r.Destination) {
			// Accepted and in progress (a rollout not yet terminal): the
			// effect may still complete, so the hold stays.
			return DispatchUnresolved, "operation.unresolved"
		}
		return DispatchMismatch, "operation.mismatch"
	case r.Outcome == connector.Mismatch:
		return DispatchMismatch, "operation.mismatch"
	case r.ProvesNoOrder():
		return DispatchFenced, "operation.fenced"
	case r.BlockedOverPriorCreate():
		return DispatchHeld, "operation.held"
	case d.parkedBlocked && (r.Outcome == connector.Fenced || r.Outcome.Tombstones()):
		return DispatchHeld, "operation.held"
	default:
		// Includes a block not yet committed durably, or proof flags that
		// are unknown (restore-proof record unreadable): retry the fence.
		// UNKNOWN, NOT_FOUND_NOW, UNAVAILABLE, REFUSED_RESTORE_SUSPECTED or an
		// unrecognised value: the order may exist, so hold.
		return DispatchUnresolved, "operation.unresolved"
	}
}

// ConflictFacts is what the service preserves about a MISMATCH: the reason
// and every destination row reported for the op_ref, exactly as reported,
// so an operator sees the whole conflict and no row is chosen as success.
type ConflictFacts struct {
	Reason string            `json:"reason"`
	Rows   []connector.Order `json:"rows"`
}

func conflictFacts(r connector.Result) []byte {
	c := ConflictFacts{Reason: r.Reason, Rows: []connector.Order{}}
	if c.Reason == "" {
		c.Reason = string(r.Outcome)
	}
	if len(r.Duplicates) > 0 {
		c.Reason = ConflictReasonDuplicateRows
	}
	if r.Destination != nil {
		c.Rows = append(c.Rows, *r.Destination)
	}
	c.Rows = append(c.Rows, r.Duplicates...)
	b, _ := json.Marshal(c)
	return b
}

// attemptRecorder, when a build sets it, appends one row per recorded
// connector round trip in the outcome's own transaction (the dispatch row
// keeps only the latest outcome; the flight recorder sets it).
var attemptRecorder func(ctx context.Context, tx pgx.Tx, d *dispatchRow, r connector.Result, status string) error

// finalSettlement is the accounting of one settling transition: of the
// exposure the operation held, what is committed and what is returned.
// recorded is false for a witnessed settlement written before final-charge
// settlement existed: it keeps its original meaning (the whole ceiling) and
// is not restated as an observed charge.
type finalSettlement struct {
	exposure, committed, released int64
	observed, recorded            bool
	proof                         string
}

// settlementFor decides the accounting of a COMMITTED outcome (Gate 0,
// G0-4). The charge comes from the destination's matching final record. A
// settlement of this operation that the independent witness already holds
// (the engine's own transaction was lost, or an older primary was restored)
// is authoritative for the amount: the same charge is applied again, once;
// a destination that now reports a different charge is a contradiction, and
// the error keeps the exposure held.
func (e *Engine) settlementFor(ctx context.Context, d *dispatchRow, r connector.Result) (finalSettlement, error, error) {
	s := finalSettlement{exposure: d.amount, recorded: true}
	charge, observed, cerr := d.m.finalCharge(r.Destination, d.amount)
	if cerr != nil {
		return s, cerr, nil
	}
	s.committed, s.released, s.observed = charge, d.amount-charge, observed
	if r.Destination != nil {
		s.proof = r.Destination.ID
	}
	if e.Anchor == nil {
		return s, nil, nil
	}
	recs, err := e.Anchor.RecordsFor(ctx, d.tenant, d.opRef)
	if err != nil {
		return s, nil, dependency("recovery anchor", err)
	}
	for _, rec := range recs {
		if rec.Type != anchor.Outcome {
			continue
		}
		var w anchor.OutcomeRecord
		if err := json.Unmarshal(rec.Payload, &w); err != nil {
			return s, nil, fmt.Errorf("anchor record %d: %w", rec.Seq, err)
		}
		if w.Status != DispatchCommitted || w.Move != moveFor(DispatchCommitted) {
			continue
		}
		if w.CommittedMinor == nil {
			// Witnessed before final-charge settlement: ceiling only.
			s.committed, s.released, s.observed, s.recorded = d.amount, 0, false, false
			break
		}
		if w.ExposureMinor == nil || *w.ExposureMinor != d.amount || *w.CommittedMinor != charge {
			return s, fmt.Errorf("the witness holds a settlement of %d for this operation; the destination now reports %d", *w.CommittedMinor, charge), nil
		}
		break // the first witnessed settlement is the operation's settlement
	}
	return s, nil, nil
}

// insideConsistencyWindow reports whether the route's declared consistency
// window has not yet passed since the operation's handoff. An operation that
// is still PENDING is handed off by the transaction about to record this
// answer, so it is always inside a non-zero window; so is a row with no
// recorded handoff time.
func (e *Engine) insideConsistencyWindow(ctx context.Context, tenant, opRef string, pending bool) (bool, error) {
	if e.Cfg.ConsistencyWindow <= 0 {
		return false, nil
	}
	if pending {
		return true, nil
	}
	var inside bool
	err := e.Pool.QueryRow(ctx, `SELECT handoff_at IS NULL OR clock_timestamp() < handoff_at + $3::double precision * interval '1 second'
		FROM steelmatter.dispatches WHERE tenant_id = $1 AND op_ref = $2`, tenant, opRef, e.Cfg.ConsistencyWindow.Seconds()).Scan(&inside)
	if err != nil {
		return false, classify(err)
	}
	return inside, nil
}

// applySettlementTx is the one settlement of an operation: the bucket move,
// the dispatch record with its final charge, the recorded attempt, the
// witness in the recovery anchor, the pool holds and the event, all in the
// caller's transaction. The caller holds the mandate and dispatch locks and
// has checked that the row is still in d.status. The settlement worker
// calls it for every outcome it records; a confirmed repair of a metered
// operation calls it with the charge its proof established (repairRef set),
// so a manual recovery settles exactly as a verified readback does.
func (e *Engine) applySettlementTx(ctx context.Context, tx pgx.Tx, d *dispatchRow, r connector.Result, status, event, eventID string, fs finalSettlement, author, repairRef string) (changed bool, err error) {
	order := ""
	if r.Destination != nil {
		order = r.Destination.ID
	}
	var move string
	switch status {
	case DispatchCommitted:
		// Commit the final charge and return the unused remainder of the
		// hold in the same statement: the buckets stay conserved.
		move = `UPDATE steelmatter.mandates SET unresolved_minor = unresolved_minor - $3, committed_minor = committed_minor + $4,
			available_minor = available_minor + $5 WHERE tenant_id = $1 AND mandate_id = $2`
	case DispatchFenced:
		move = `UPDATE steelmatter.mandates SET unresolved_minor = unresolved_minor - $3, committed_minor = committed_minor + $4,
			available_minor = available_minor + $5 WHERE tenant_id = $1 AND mandate_id = $2`
	}
	if move != "" {
		if _, err := tx.Exec(ctx, move, d.tenant, d.mandateID, fs.exposure, fs.committed, fs.released); err != nil {
			return false, err
		}
	}
	var committedMinor, releasedMinor *int64
	if move != "" && fs.recorded {
		committedMinor, releasedMinor = &fs.committed, &fs.released
	}
	var facts, conflict []byte
	if status == DispatchCommitted && (d.status == DispatchPending || d.status == DispatchUnresolved) {
		// A repair of a held operation records its proof in the confirmed
		// repair and the witness; the row keeps the facts it was held on.
		facts, _ = json.Marshal(r.Destination)
	}
	if status == DispatchMismatch {
		conflict = conflictFacts(r)
	}
	// An operation that leaves PENDING without ever having been sent keeps
	// its marker while it stays unresolved, so a later settle can still
	// tell that no send was started.
	if _, err := tx.Exec(ctx, `UPDATE steelmatter.dispatches SET status = $3,
		last_outcome = CASE WHEN last_outcome = '`+OutcomeQueued+`' AND $3 = '`+DispatchUnresolved+`' THEN last_outcome ELSE $4 END, attempts = attempts + 1,
		destination_order = COALESCE(NULLIF($5, ''), destination_order), destination_seq = GREATEST(COALESCE(destination_seq, 0), $6),
		destination_facts = COALESCE(destination_facts, $7::jsonb), conflict_facts = COALESCE($8::jsonb, conflict_facts),
		updated_at = clock_timestamp(), settled_at = CASE WHEN $3 IN ('COMMITTED', 'FENCED') THEN clock_timestamp() END,
		committed_minor = $9, released_minor = $10, repair_ref = COALESCE(NULLIF($11, ''), repair_ref),
		handoff_at = COALESCE(handoff_at, CASE WHEN $12 THEN clock_timestamp() END)
		WHERE tenant_id = $1 AND op_ref = $2`, d.tenant, d.opRef, status, string(r.Outcome), order, r.Seq, facts, conflict, committedMinor, releasedMinor, repairRef,
		d.status == DispatchPending); err != nil {
		return false, err
	}
	if attemptRecorder != nil {
		if err := attemptRecorder(ctx, tx, d, r, status); err != nil {
			return false, err
		}
	}
	witness := anchor.OutcomeRecord{Tenant: d.tenant, OpRef: d.opRef, Destination: d.companyRef, Outcome: string(r.Outcome),
		Status: status, Move: moveFor(status), DestinationOrder: order, DestinationSeq: r.Seq, Incarnation: r.Incarnation,
		BlockCommitted: r.BlockCommitted, PriorCreate: r.PriorCreate, CreateDone: r.CreateDone, RepairID: repairRef}
	if committedMinor != nil {
		// The witness keeps the settlement itself, not only its status:
		// a restored primary re-applies exactly this charge.
		witness.ExposureMinor, witness.CommittedMinor, witness.ReleasedMinor = &fs.exposure, committedMinor, releasedMinor
		witness.Unit, witness.FinalityProof = d.m.Currency, fs.proof
	}
	if err := e.anchorOutcome(ctx, witness); err != nil {
		return false, err
	}
	if status != d.status {
		if err := e.settlePoolHoldsAt(ctx, tx, d.tenant, d.opRef, status, author, fs); err != nil {
			return false, err
		}
		body := map[string]any{"op_ref": d.opRef, "outcome": r.Outcome, "destination_order": order, "amount_minor": d.amount}
		if committedMinor != nil {
			body["committed_minor"], body["released_minor"] = fs.committed, fs.released
		}
		payload, _ := json.Marshal(body)
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.outbox (event_id, tenant_id, event_type, aggregate_id, payload, created_at)
			VALUES ($1, $2, $3, $4, $5, clock_timestamp())`, eventID, d.tenant, event, d.opRef, payload); err != nil {
			return false, err
		}
		changed = true
	}
	return changed, nil
}

func (e *Engine) recordOutcome(ctx context.Context, d *dispatchRow, r connector.Result) (bool, error) {
	status, event := d.next(r)
	d.discrepancy = ""
	var fs finalSettlement
	switch status {
	case DispatchCommitted:
		s, discrepancy, err := e.settlementFor(ctx, d, r)
		if err != nil {
			return false, err
		}
		if discrepancy != nil {
			// Not final proof of a charge within the hold: keep the whole
			// exposure and preserve the conflict for an operator.
			status, event = DispatchMismatch, "operation.mismatch"
			r.Reason = "final charge not established: " + discrepancy.Error()
			d.discrepancy = chargeNotEstablished
		}
		fs = s
	case DispatchFenced:
		// G0-3: positive block proof releases only once the destination's
		// declared consistency window has passed since the handoff. Before
		// that a late effect of the original request cannot be excluded by
		// a reading, so the exposure stays held and the fence is retried.
		// A dispatch that was provably never sent has no handoff to wait for.
		inside := false
		if !d.releasedAsUnsent {
			var err error
			if inside, err = e.insideConsistencyWindow(ctx, d.tenant, d.opRef, d.status == DispatchPending); err != nil {
				return false, err
			}
		}
		if inside {
			status, event = DispatchUnresolved, "operation.unresolved"
			r.Reason = "no-effect proof read inside the destination's minimum consistency window; the hold is retained"
		} else {
			fs = finalSettlement{exposure: d.amount, released: d.amount, recorded: true}
		}
	}
	eventID := newID("evt")
	changed := false
	err := e.inTx(ctx, d.opRef, func(tx pgx.Tx) error {
		changed = false
		// Lock order: mandate, then the dispatch row.
		if _, err := lockMandate(ctx, tx, d.tenant, d.mandateID, "FOR UPDATE"); err != nil {
			return err
		}
		var current, marker string
		if err := tx.QueryRow(ctx, `SELECT status, COALESCE(last_outcome, '') FROM steelmatter.dispatches WHERE tenant_id = $1 AND op_ref = $2 FOR UPDATE`,
			d.tenant, d.opRef).Scan(&current, &marker); err != nil {
			return err
		}
		if d.releasedAsUnsent && marker != OutcomeQueued {
			return nil // a send has started since this settle read the row: nothing is released on "never sent"
		}
		// The fencing token is compared here, under the mandate and
		// operation locks: a worker that lost its lease records nothing and
		// moves nothing, whatever the destination answered it.
		if err := e.verifyLease(ctx, tx, d.tenant, d.mandateID, d.opRef, leaseSettle, d.lease); err != nil {
			return err
		}
		if current != d.status {
			return nil // another settler recorded a transition first
		}
		c, err := e.applySettlementTx(ctx, tx, d, r, status, event, eventID, fs, "settle", "")
		if err != nil {
			return err
		}
		changed = c
		// W6 (engineering build §4): the status update and the bucket move
		// share this transaction; an interruption here rolls both back. The
		// anchor outcome appended above may survive and is inspected
		// independently on the next settle.
		return failpoint.Inject(ctx, failpoint.SettleBeforeRecordCommit)
	})
	return changed && err == nil, err
}
