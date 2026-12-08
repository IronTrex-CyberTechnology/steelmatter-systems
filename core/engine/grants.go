package engine

// Module 1 §5C: delegated authority narrowed under the root mandate
// (constitution M1-01, C01). The mandate remains the financial owner and the
// first lock; a grant chain is locked root to leaf after it. Every constraint
// is resolved by intersection from the mandate down to the leaf, at
// evaluation, at admission and before any previously unsent work.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
)

// Deny reason and error codes introduced by delegation.
const (
	DenyCeilingExceeded      = "CEILING_EXCEEDED"
	CodeGrantRequestConflict = "GRANT_REQUEST_CONFLICT"
	CodeGrantScopeExceeds    = "GRANT_SCOPE_EXCEEDS_PARENT"
)

// MaxGrantDepth bounds lineage traversal.
const MaxGrantDepth = 8

// GrantRequest is the owner's request for a child grant under a mandate.
type GrantRequest struct {
	MandateID              string
	ParentGrantID          string // "" for a first-level grant under the mandate
	ExpectedParentRevision int64  // required with ParentGrantID
	RequestID              string // idempotency key per mandate
	ActorIDs               []string
	SupplierIDs            []string
	DeliveryIDs            []string
	CeilingMinor           int64
	ValidFrom              string // "" means now
	ValidUntil             string
}

// GrantView is one grant at its current revision.
type GrantView struct {
	GrantID       string   `json:"grant_id"`
	MandateID     string   `json:"mandate_id"`
	ParentGrantID string   `json:"parent_grant_id,omitempty"`
	Depth         int      `json:"depth"`
	Revision      int64    `json:"revision"`
	Status        string   `json:"status"`
	OwnerID       string   `json:"owner_id"`
	Audience      string   `json:"audience"`
	ActionKinds   []string `json:"action_kinds"`
	ActorIDs      []string `json:"actor_ids"`
	SupplierIDs   []string `json:"supplier_ids"`
	DeliveryIDs   []string `json:"delivery_ids"`
	CeilingMinor  int64    `json:"ceiling_minor"`
	Currency      string   `json:"currency"`
	ValidFrom     string   `json:"valid_from"`
	ValidUntil    string   `json:"valid_until"`
	ScopeDigest   string   `json:"scope_digest"`
	CreatedAt     string   `json:"created_at"`
	RevokedAt     string   `json:"revoked_at,omitempty"`
}

// EffectiveScope is the intersection from the mandate down to a grant.
type EffectiveScope struct {
	actionKinds  []string
	ActorIDs     []string `json:"actor_ids"`
	SupplierIDs  []string `json:"supplier_ids"`
	DeliveryIDs  []string `json:"delivery_ids"`
	CeilingMinor int64    `json:"ceiling_minor"`
	ValidFrom    string   `json:"valid_from"`
	ValidUntil   string   `json:"valid_until"`
	// Live is whether the whole lineage authorises new effects now; Reason
	// names the first failing link otherwise.
	Live        bool   `json:"live"`
	Reason      string `json:"reason,omitempty"`
	ChainDigest string `json:"chain_digest"`
	// GrantIDs is the lineage root first (pool bindings by grant subtree).
	GrantIDs []string `json:"grant_ids"`
}

// GrantLineageView is GET /v1/grants/{grant_id}.
type GrantLineageView struct {
	Grant     GrantView      `json:"grant"`
	Lineage   []GrantView    `json:"lineage"` // root first
	Effective EffectiveScope `json:"effective"`
	AsOf      string         `json:"as_of"`
}

// GrantRevokeView is POST /v1/grants/{grant_id}/revoke.
type GrantRevokeView struct {
	GrantID           string   `json:"grant_id"`
	Status            string   `json:"status"`
	RevokedAt         string   `json:"revoked_at"`
	RevokedGrantIDs   []string `json:"revoked_grant_ids"` // the grant and every descendant revoked by this call
	ReleasedMinor     int64    `json:"released_minor"`
	ReleasedPermitIDs []string `json:"released_permit_ids"`
	InFlight          []string `json:"in_flight"`
	Buckets           Buckets  `json:"buckets"`
}

// grantLink is one grant in a chain with its current revision.
type grantLink struct {
	GrantID     string
	Parent      string
	Depth       int
	Status      string
	Revision    int64
	Audience    string
	ActionKinds []string
	Actors      []string
	Suppliers   []string
	Deliveries  []string
	Ceiling     int64
	ValidFrom   time.Time
	ValidUntil  time.Time
	Owner       string
	ScopeDigest string
	CreatedAt   time.Time
	RevokedAt   *time.Time
}

// grantChain is a lineage root to leaf, read under locks.
type grantChain struct {
	Links []grantLink
}

const grantLinkCols = `g.grant_id, COALESCE(g.parent_grant_id, ''), g.depth, g.status, g.current_revision, r.audience, r.action_kinds, r.actor_ids,
	r.supplier_ids, r.delivery_ids, r.ceiling_minor, r.valid_from, r.valid_until, g.owner_principal, r.scope_digest, g.created_at, g.revoked_at`

func scanGrantLink(row pgx.Row) (grantLink, error) {
	var l grantLink
	err := row.Scan(&l.GrantID, &l.Parent, &l.Depth, &l.Status, &l.Revision, &l.Audience, &l.ActionKinds, &l.Actors, &l.Suppliers, &l.Deliveries,
		&l.Ceiling, &l.ValidFrom, &l.ValidUntil, &l.Owner, &l.ScopeDigest, &l.CreatedAt, &l.RevokedAt)
	return l, err
}

// loadGrantChain reads the lineage of grantID root first, locking each row
// in that order with mode ("FOR SHARE", "FOR UPDATE" or "" for a plain
// read). The caller holds the mandate lock already. The chain is followed by
// parent references, one bounded hop at a time, so a corrupt or excessive
// lineage is refused rather than traversed.
func loadGrantChain(ctx context.Context, tx pgx.Tx, tenant, grantID, mode string) (*grantChain, error) {
	var leafToRoot []grantLink
	cur := grantID
	for hop := 0; cur != ""; hop++ {
		if hop >= MaxGrantDepth {
			return nil, fault("AUTHORITY_REVOKED", "grant lineage of %s exceeds the supported depth", grantID)
		}
		lock := ""
		if mode != "" {
			lock = " " + mode + " OF g"
		}
		l, err := scanGrantLink(tx.QueryRow(ctx, `SELECT `+grantLinkCols+` FROM steelmatter.grants g
			JOIN steelmatter.grant_revisions r ON r.tenant_id = g.tenant_id AND r.grant_id = g.grant_id AND r.revision = g.current_revision
			WHERE g.tenant_id = $1 AND g.grant_id = $2`+lock, tenant, cur))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fault("NOT_FOUND", "grant not found")
		}
		if err != nil {
			return nil, err
		}
		leafToRoot = append(leafToRoot, l)
		cur = l.Parent
	}
	// Locks must be taken root first; the chain was discovered leaf first,
	// so re-lock in root order when a lock mode was requested.
	c := &grantChain{}
	for i := len(leafToRoot) - 1; i >= 0; i-- {
		c.Links = append(c.Links, leafToRoot[i])
	}
	if mode != "" {
		for _, l := range c.Links {
			if _, err := tx.Exec(ctx, `SELECT 1 FROM steelmatter.grants WHERE tenant_id = $1 AND grant_id = $2 `+mode, tenant, l.GrantID); err != nil {
				return nil, err
			}
		}
	}
	return c, nil
}

// Digest binds the exact revisions of every link.
func (c *grantChain) Digest() string {
	parts := make([]string, 0, len(c.Links))
	for _, l := range c.Links {
		parts = append(parts, l.GrantID+"@"+fmt.Sprint(l.Revision))
	}
	sum := sha256.Sum256([]byte("grant-chain:" + strings.Join(parts, ">")))
	return hex.EncodeToString(sum[:])
}

func (c *grantChain) leaf() grantLink { return c.Links[len(c.Links)-1] }

func intersect(a, b []string) []string {
	out := []string{}
	for _, x := range a {
		if slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

// effective intersects the mandate's constraints with every link, root to
// leaf. Validity windows intersect; ceilings take the minimum; identifier
// sets intersect.
func (c *grantChain) effective(m *mandateRow, mandateIssued, mandateExpires time.Time, limit int64, now time.Time) EffectiveScope {
	s := EffectiveScope{actionKinds: []string{m.Operation}, ActorIDs: append([]string{}, m.Actors...), SupplierIDs: append([]string{}, m.Supplier...), DeliveryIDs: append([]string{}, m.Delivery...),
		CeilingMinor: limit, Live: true}
	sort.Strings(s.ActorIDs)
	sort.Strings(s.SupplierIDs)
	sort.Strings(s.DeliveryIDs)
	from, until := mandateIssued, mandateExpires
	if m.Status != "ACTIVE" {
		s.Live, s.Reason = false, "mandate is revoked"
	} else if m.Expired {
		s.Live, s.Reason = false, "mandate has expired"
	}
	for _, l := range c.Links {
		s.actionKinds = intersect(s.actionKinds, l.ActionKinds)
		s.ActorIDs = intersect(s.ActorIDs, l.Actors)
		s.SupplierIDs = intersect(s.SupplierIDs, l.Suppliers)
		s.DeliveryIDs = intersect(s.DeliveryIDs, l.Deliveries)
		if l.Ceiling < s.CeilingMinor {
			s.CeilingMinor = l.Ceiling
		}
		if l.ValidFrom.After(from) {
			from = l.ValidFrom
		}
		if l.ValidUntil.Before(until) {
			until = l.ValidUntil
		}
		if s.Live {
			switch {
			case l.Status != "ACTIVE":
				s.Live, s.Reason = false, "grant "+l.GrantID+" is revoked"
			case l.Audience != m.Audience:
				s.Live, s.Reason = false, "grant "+l.GrantID+" names another destination"
			case now.Before(l.ValidFrom):
				s.Live, s.Reason = false, "grant "+l.GrantID+" is not yet valid"
			case !now.Before(l.ValidUntil):
				s.Live, s.Reason = false, "grant "+l.GrantID+" has expired"
			}
		}
	}
	s.ValidFrom, s.ValidUntil = ts(from), ts(until)
	s.ChainDigest = c.Digest()
	s.GrantIDs = []string{}
	for _, l := range c.Links {
		s.GrantIDs = append(s.GrantIDs, l.GrantID)
	}
	return s
}

// requireActionKind checks the operation in the signed mandate and every
// delegated link. A purchase-only record cannot authorize a restart.
func (m *mandateRow) requireActionKind(kind string, scope *EffectiveScope) error {
	if m.Operation != kind || (scope != nil && !slices.Contains(scope.actionKinds, kind)) {
		return fault("FORBIDDEN", "authority does not include action kind %s", kind)
	}
	return nil
}

// chainIDs returns the lineage of a scope, or nil for an undelegated operation.
func chainIDs(s *EffectiveScope) []string {
	if s == nil {
		return nil
	}
	return s.GrantIDs
}

// grantDenial applies the lineage to one action at evaluation, admission
// or before unsent work. It returns a deny reason and message, or "".
// Scope narrowing failures use the same reasons the mandate uses; a revoked
// or expired link is AUTHORITY_REVOKED or MANDATE_EXPIRED naming the grant.
func grantDenial(s EffectiveScope, actor, supplier, delivery string, amount int64) (reason, msg string) {
	switch {
	case !s.Live && strings.Contains(s.Reason, "revoked"):
		return "AUTHORITY_REVOKED", s.Reason
	case !s.Live:
		return "MANDATE_EXPIRED", s.Reason
	case !slices.Contains(s.ActorIDs, actor):
		return "ACTOR_MISMATCH", "the actor is outside the delegated grant"
	case !slices.Contains(s.SupplierIDs, supplier):
		return "SUPPLIER_NOT_PERMITTED", "supplier is outside the delegated grant"
	case !slices.Contains(s.DeliveryIDs, delivery):
		return "DELIVERY_NOT_PERMITTED", "delivery point is outside the delegated grant"
	case amount > s.CeilingMinor:
		return DenyCeilingExceeded, fmt.Sprintf("the amount exceeds the delegated per-operation ceiling of %d", s.CeilingMinor)
	}
	return "", ""
}

// mandateWindow reads the mandate's limit and validity for scope intersection.
func mandateWindow(ctx context.Context, tx pgx.Tx, tenant, mandateID string) (issued, expires time.Time, limit int64, now time.Time, err error) {
	err = tx.QueryRow(ctx, `SELECT issued_at, expires_at, limit_minor, clock_timestamp() FROM steelmatter.mandates WHERE tenant_id = $1 AND mandate_id = $2`,
		tenant, mandateID).Scan(&issued, &expires, &limit, &now)
	return
}

// grantScopeFor loads and applies the instruction's grant lineage, if any,
// under the mandate lock. mode locks the chain. It returns nil when the
// instruction is not delegated.
func (e *Engine) grantScopeFor(ctx context.Context, tx pgx.Tx, tenant, grantID, mandateID, mode string, m *mandateRow) (*EffectiveScope, error) {
	if grantID == "" {
		return nil, nil
	}
	c, err := loadGrantChain(ctx, tx, tenant, grantID, mode)
	if err != nil {
		return nil, err
	}
	issued, expires, limit, now, err := mandateWindow(ctx, tx, tenant, mandateID)
	if err != nil {
		return nil, err
	}
	s := c.effective(m, issued, expires, limit, now)
	return &s, nil
}

// recordOperationGrant binds a new issuance to the lineage it was authorised under.
func recordOperationGrant(ctx context.Context, tx pgx.Tx, tenant, opRef, grantID string, s *EffectiveScope) error {
	if s == nil {
		return nil
	}
	var revision int64
	if err := tx.QueryRow(ctx, `SELECT current_revision FROM steelmatter.grants WHERE tenant_id = $1 AND grant_id = $2`, tenant, grantID).Scan(&revision); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO steelmatter.operation_grants (tenant_id, op_ref, grant_id, revision, chain_digest) VALUES ($1, $2, $3, $4, $5)`,
		tenant, opRef, grantID, revision, s.ChainDigest)
	return err
}

// requireSameLineage refuses admission of an operation whose lineage changed
// since its permit was issued (a new leaf revision cannot inherit it).
func requireSameLineage(ctx context.Context, tx pgx.Tx, tenant, opRef string, s *EffectiveScope) error {
	if s == nil {
		return nil
	}
	var digest string
	err := tx.QueryRow(ctx, `SELECT chain_digest FROM steelmatter.operation_grants WHERE tenant_id = $1 AND op_ref = $2`, tenant, opRef).Scan(&digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return fault("AUTHORITY_REVOKED", "the permit was not issued under the instruction's grant lineage")
	}
	if err != nil {
		return err
	}
	if digest != s.ChainDigest {
		return fault("AUTHORITY_REVOKED", "the grant lineage changed since the permit was issued; re-evaluate")
	}
	return nil
}

// grantLiveFor reports, without locks, whether an operation's grant lineage
// still authorises new effects: used by settlement before any unsent send.
// An operation without a grant is always live from the grant's point of view.
func (e *Engine) grantLiveFor(ctx context.Context, tenant, opRef, kind string) (bool, error) {
	var grantID, issuedGrant, issuedDigest, mandateID string
	err := e.Pool.QueryRow(ctx, `SELECT COALESCE(n.grant_id, ''), COALESCE(g.grant_id, ''), COALESCE(g.chain_digest, ''), i.mandate_id
		FROM steelmatter.issuances i JOIN steelmatter.instructions n ON n.tenant_id = i.tenant_id AND n.instruction_id = i.instruction_id
		LEFT JOIN steelmatter.operation_grants g ON g.tenant_id = i.tenant_id AND g.op_ref = i.operation_id
		WHERE i.tenant_id = $1 AND i.operation_id = $2`, tenant, opRef).Scan(&grantID, &issuedGrant, &issuedDigest, &mandateID)
	if err != nil {
		return false, err
	}
	if grantID != issuedGrant {
		return false, nil
	}
	if grantID == "" {
		return true, nil
	}
	live := false
	err = e.readSnapshot(ctx, func(tx pgx.Tx) error {
		m, err := lockMandate(ctx, tx, tenant, mandateID, "")
		if err != nil {
			return err
		}
		s, err := e.grantScopeFor(ctx, tx, tenant, grantID, mandateID, "", m)
		if err != nil {
			return err
		}
		live = s != nil && s.Live && s.ChainDigest == issuedDigest && m.requireActionKind(kind, s) == nil
		return nil
	})
	return live, err
}

// ---- administration ----

func grantRequestDigest(r GrantRequest) string {
	norm := GrantRequest{MandateID: r.MandateID, ParentGrantID: r.ParentGrantID, ExpectedParentRevision: r.ExpectedParentRevision, RequestID: r.RequestID,
		ActorIDs: sorted(r.ActorIDs), SupplierIDs: sorted(r.SupplierIDs), DeliveryIDs: sorted(r.DeliveryIDs), CeilingMinor: r.CeilingMinor,
		ValidFrom: r.ValidFrom, ValidUntil: r.ValidUntil}
	raw, _ := json.Marshal(norm)
	sum := sha256.Sum256(append([]byte("grant-request:"), raw...))
	return hex.EncodeToString(sum[:])
}

func sorted(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

func subset(child, parent []string) (string, bool) {
	for _, c := range child {
		if !slices.Contains(parent, c) {
			return c, false
		}
	}
	return "", true
}

// CreateGrant creates a grant under a mandate (201), or returns the grant an
// identical request already created (200). The caller must be the mandate's
// owner. A child's constraints must lie within the parent's effective
// constraints; widening is refused with GRANT_SCOPE_EXCEEDS_PARENT.
func (e *Engine) CreateGrant(ctx context.Context, p auth.Principal, r GrantRequest) (*GrantView, bool, error) {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, false, err
	}
	if p.Kind != auth.Owner {
		return nil, false, fault("FORBIDDEN", "only the mandate owner delegates authority")
	}
	if r.ParentGrantID != "" && r.ExpectedParentRevision < 1 {
		return nil, false, fault("SCHEMA_VIOLATION", "expected_parent_revision is required with parent_grant_id")
	}
	var validFrom, validUntil time.Time
	var err error
	if r.ValidFrom != "" {
		if validFrom, err = contract.ParseTimestamp(r.ValidFrom); err != nil {
			return nil, false, fault("INVALID_TIMESTAMP", "valid_from: %v", err)
		}
	}
	if validUntil, err = contract.ParseTimestamp(r.ValidUntil); err != nil {
		return nil, false, fault("INVALID_TIMESTAMP", "valid_until: %v", err)
	}
	digest := grantRequestDigest(r)
	grantID := newID("grant")
	var view *GrantView
	created := false
	err = e.inTx(ctx, "", func(tx pgx.Tx) error {
		view, created = nil, false
		// Root guard first: the mandate, FOR UPDATE.
		m, err := lockMandate(ctx, tx, p.Tenant, r.MandateID, "FOR UPDATE")
		if err != nil {
			return err
		}
		var owner string
		if err := tx.QueryRow(ctx, `SELECT owner_principal FROM steelmatter.mandates WHERE tenant_id = $1 AND mandate_id = $2`, p.Tenant, r.MandateID).Scan(&owner); err != nil {
			return err
		}
		if owner != p.ID {
			return fault("NOT_FOUND", "mandate not found") // no disclosure to other owners
		}
		// Idempotent repeat or conflicting reuse of the request ID.
		var existingID, existingDigest string
		err = tx.QueryRow(ctx, `SELECT grant_id, request_digest FROM steelmatter.grants WHERE tenant_id = $1 AND mandate_id = $2 AND request_id = $3`,
			p.Tenant, r.MandateID, r.RequestID).Scan(&existingID, &existingDigest)
		switch {
		case err == nil && existingDigest == digest:
			view, err = loadGrant(ctx, tx, p.Tenant, existingID, m.Audience)
			return err
		case err == nil:
			return fault(CodeGrantRequestConflict, "request_id %s was used with a different grant request", r.RequestID)
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		if err := m.usable(); err != nil {
			return err
		}
		issued, expires, limit, now, err := mandateWindow(ctx, tx, p.Tenant, r.MandateID)
		if err != nil {
			return err
		}
		if validFrom.IsZero() {
			validFrom = now.Truncate(time.Second)
		}
		if !validUntil.After(validFrom) {
			return fault("INVALID_TIME_RANGE", "valid_until must be after valid_from")
		}
		// The parent's effective scope (the mandate's own for a root grant).
		parent := EffectiveScope{ActorIDs: sorted(m.Actors), SupplierIDs: sorted(m.Supplier), DeliveryIDs: sorted(m.Delivery), CeilingMinor: limit,
			ValidFrom: ts(issued), ValidUntil: ts(expires), Live: true}
		depth := 1
		if r.ParentGrantID != "" {
			c, err := loadGrantChain(ctx, tx, p.Tenant, r.ParentGrantID, "FOR SHARE")
			if err != nil {
				return err
			}
			leaf := c.leaf()
			if leaf.Status != "ACTIVE" {
				return fault("AUTHORITY_REVOKED", "parent grant %s is revoked", r.ParentGrantID)
			}
			if leaf.Revision != r.ExpectedParentRevision {
				return fault("REVISION_STALE", "parent grant %s is at revision %d, not %d", r.ParentGrantID, leaf.Revision, r.ExpectedParentRevision)
			}
			var parentMandate string
			if err := tx.QueryRow(ctx, `SELECT mandate_id FROM steelmatter.grants WHERE tenant_id = $1 AND grant_id = $2`, p.Tenant, r.ParentGrantID).Scan(&parentMandate); err != nil {
				return err
			}
			if parentMandate != r.MandateID {
				return fault(CodeGrantScopeExceeds, "parent grant belongs to another mandate")
			}
			parent = c.effective(m, issued, expires, limit, now)
			if err := m.requireActionKind(m.Operation, &parent); err != nil {
				return err
			}
			depth = leaf.Depth + 1
			if depth > MaxGrantDepth {
				return fault(CodeGrantScopeExceeds, "grant lineage would exceed depth %d", MaxGrantDepth)
			}
		}
		for _, chk := range []struct {
			name          string
			child, parent []string
		}{{"actor", r.ActorIDs, parent.ActorIDs}, {"supplier", r.SupplierIDs, parent.SupplierIDs}, {"delivery", r.DeliveryIDs, parent.DeliveryIDs}} {
			if x, ok := subset(chk.child, chk.parent); !ok {
				return fault(CodeGrantScopeExceeds, "%s %s is outside the parent's scope", chk.name, x)
			}
		}
		if r.CeilingMinor > parent.CeilingMinor {
			return fault(CodeGrantScopeExceeds, "ceiling %d exceeds the parent's ceiling %d", r.CeilingMinor, parent.CeilingMinor)
		}
		pFrom, _ := contract.ParseTimestamp(parent.ValidFrom)
		pUntil, _ := contract.ParseTimestamp(parent.ValidUntil)
		if validFrom.Before(pFrom) || validUntil.After(pUntil) {
			return fault(CodeGrantScopeExceeds, "validity window is outside the parent's window %s to %s", parent.ValidFrom, parent.ValidUntil)
		}
		scope := map[string]any{"audience": m.Audience, "action_kinds": []string{m.Operation}, "actor_ids": sorted(r.ActorIDs),
			"supplier_ids": sorted(r.SupplierIDs), "delivery_ids": sorted(r.DeliveryIDs), "ceiling_minor": r.CeilingMinor,
			"valid_from": ts(validFrom), "valid_until": ts(validUntil)}
		scopeRaw, _ := json.Marshal(scope)
		scopeSum := sha256.Sum256(scopeRaw)
		var parentID any
		if r.ParentGrantID != "" {
			parentID = r.ParentGrantID
		}
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.grants (tenant_id, grant_id, mandate_id, parent_grant_id, depth, status, owner_principal, request_id,
			request_digest, current_revision, created_at) VALUES ($1, $2, $3, $4, $5, 'ACTIVE', $6, $7, $8, 1, $9)`,
			p.Tenant, grantID, r.MandateID, parentID, depth, p.ID, r.RequestID, digest, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.grant_revisions (tenant_id, grant_id, revision, audience, action_kinds, actor_ids, supplier_ids, delivery_ids,
			ceiling_minor, valid_from, valid_until, scope_digest, issued_by, created_at) VALUES ($1, $2, 1, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
			p.Tenant, grantID, m.Audience, []string{m.Operation}, sorted(r.ActorIDs), sorted(r.SupplierIDs), sorted(r.DeliveryIDs), r.CeilingMinor,
			validFrom, validUntil, hex.EncodeToString(scopeSum[:]), p.ID, now); err != nil {
			return err
		}
		payload, _ := json.Marshal(map[string]any{"grant_id": grantID, "mandate_id": r.MandateID, "parent_grant_id": r.ParentGrantID, "owner": p.ID,
			"ceiling_minor": r.CeilingMinor})
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.outbox (event_id, tenant_id, event_type, aggregate_id, payload, created_at)
			VALUES ($1, $2, 'grant.created', $3, $4, $5)`, newID("evt"), p.Tenant, grantID, payload, now); err != nil {
			return err
		}
		created = true
		view, err = loadGrant(ctx, tx, p.Tenant, grantID, m.Audience)
		return err
	})
	if err != nil {
		return nil, false, err
	}
	return view, created, nil
}

func loadGrant(ctx context.Context, tx pgx.Tx, tenant, grantID, _ string) (*GrantView, error) {
	l, err := scanGrantLink(tx.QueryRow(ctx, `SELECT `+grantLinkCols+` FROM steelmatter.grants g
		JOIN steelmatter.grant_revisions r ON r.tenant_id = g.tenant_id AND r.grant_id = g.grant_id AND r.revision = g.current_revision
		WHERE g.tenant_id = $1 AND g.grant_id = $2`, tenant, grantID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fault("NOT_FOUND", "grant not found")
	}
	if err != nil {
		return nil, err
	}
	var mandateID string
	if err := tx.QueryRow(ctx, `SELECT mandate_id FROM steelmatter.grants WHERE tenant_id = $1 AND grant_id = $2`, tenant, grantID).Scan(&mandateID); err != nil {
		return nil, err
	}
	return linkView(l, mandateID), nil
}

func linkView(l grantLink, mandateID string) *GrantView {
	v := &GrantView{GrantID: l.GrantID, MandateID: mandateID, ParentGrantID: l.Parent, Depth: l.Depth, Revision: l.Revision, Status: l.Status, OwnerID: l.Owner,
		Audience: l.Audience, ActionKinds: l.ActionKinds, ActorIDs: l.Actors, SupplierIDs: l.Suppliers, DeliveryIDs: l.Deliveries, CeilingMinor: l.Ceiling,
		Currency: contract.Currency, ValidFrom: ts(l.ValidFrom), ValidUntil: ts(l.ValidUntil), ScopeDigest: l.ScopeDigest, CreatedAt: ts(l.CreatedAt)}
	if l.RevokedAt != nil {
		v.RevokedAt = ts(*l.RevokedAt)
	}
	return v
}

// GetGrant returns a grant with its lineage and effective scope to the
// mandate's owner, an operator or an observer of the tenant.
func (e *Engine) GetGrant(ctx context.Context, p auth.Principal, grantID string) (*GrantLineageView, error) {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, err
	}
	switch p.Kind {
	case auth.Owner, auth.Operator, auth.Observer:
	default:
		return nil, fault("FORBIDDEN", "principal kind %s may not read grants", p.Kind)
	}
	var v *GrantLineageView
	err := e.readSnapshot(ctx, func(tx pgx.Tx) error {
		var mandateID, owner string
		err := tx.QueryRow(ctx, `SELECT g.mandate_id, m.owner_principal FROM steelmatter.grants g JOIN steelmatter.mandates m
			ON m.tenant_id = g.tenant_id AND m.mandate_id = g.mandate_id WHERE g.tenant_id = $1 AND g.grant_id = $2`, p.Tenant, grantID).Scan(&mandateID, &owner)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && p.Kind == auth.Owner && owner != p.ID) {
			return fault("NOT_FOUND", "grant not found")
		}
		if err != nil {
			return err
		}
		m, err := lockMandate(ctx, tx, p.Tenant, mandateID, "")
		if err != nil {
			return err
		}
		c, err := loadGrantChain(ctx, tx, p.Tenant, grantID, "")
		if err != nil {
			return err
		}
		issued, expires, limit, now, err := mandateWindow(ctx, tx, p.Tenant, mandateID)
		if err != nil {
			return err
		}
		v = &GrantLineageView{Lineage: []GrantView{}, Effective: c.effective(m, issued, expires, limit, now)}
		for _, l := range c.Links {
			v.Lineage = append(v.Lineage, *linkView(l, mandateID))
		}
		v.Grant = v.Lineage[len(v.Lineage)-1]
		return asOf(ctx, tx, &v.AsOf)
	})
	if err != nil {
		return nil, err
	}
	return v, nil
}

// RevokeGrant revokes a grant and every descendant under the root guard,
// releases their unused reservations and lists their in-flight operations.
// Repeating it returns the same state. Already attempted work is untouched
// and remains inspectable; the settle worker never sends it.
func (e *Engine) RevokeGrant(ctx context.Context, p auth.Principal, grantID string) (*GrantRevokeView, error) {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, err
	}
	if p.Kind != auth.Owner {
		return nil, fault("FORBIDDEN", "only the mandate owner revokes a grant")
	}
	var v GrantRevokeView
	err := e.inTx(ctx, "", func(tx pgx.Tx) error {
		v = GrantRevokeView{GrantID: grantID, RevokedGrantIDs: []string{}, ReleasedPermitIDs: []string{}, InFlight: []string{}}
		var mandateID string
		err := tx.QueryRow(ctx, `SELECT mandate_id FROM steelmatter.grants WHERE tenant_id = $1 AND grant_id = $2`, p.Tenant, grantID).Scan(&mandateID)
		if errors.Is(err, pgx.ErrNoRows) {
			return fault("NOT_FOUND", "grant not found")
		}
		if err != nil {
			return err
		}
		if _, err := lockMandate(ctx, tx, p.Tenant, mandateID, "FOR UPDATE"); err != nil {
			return err
		}
		var owner string
		if err := tx.QueryRow(ctx, `SELECT owner_principal FROM steelmatter.mandates WHERE tenant_id = $1 AND mandate_id = $2`, p.Tenant, mandateID).Scan(&owner); err != nil {
			return err
		}
		if owner != p.ID {
			return fault("NOT_FOUND", "grant not found")
		}
		// The subtree, root first, locked in that order.
		rows, err := tx.Query(ctx, `WITH RECURSIVE sub AS (
				SELECT grant_id, status, depth FROM steelmatter.grants WHERE tenant_id = $1 AND grant_id = $2
				UNION ALL
				SELECT g.grant_id, g.status, g.depth FROM steelmatter.grants g JOIN sub ON g.parent_grant_id = sub.grant_id AND g.tenant_id = $1)
			SELECT grant_id, status FROM sub ORDER BY depth, grant_id`, p.Tenant, grantID)
		if err != nil {
			return err
		}
		var subtree []string
		var toRevoke []string
		for rows.Next() {
			var id, status string
			if err := rows.Scan(&id, &status); err != nil {
				rows.Close()
				return err
			}
			subtree = append(subtree, id)
			if status == "ACTIVE" {
				toRevoke = append(toRevoke, id)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range subtree {
			if _, err := tx.Exec(ctx, `SELECT 1 FROM steelmatter.grants WHERE tenant_id = $1 AND grant_id = $2 FOR UPDATE`, p.Tenant, id); err != nil {
				return err
			}
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT date_trunc('second', clock_timestamp())`).Scan(&now); err != nil {
			return err
		}
		if len(toRevoke) > 0 {
			if _, err := tx.Exec(ctx, `UPDATE steelmatter.grants SET status = 'REVOKED', revoked_at = $3, revoked_by = $4
				WHERE tenant_id = $1 AND grant_id = ANY($2) AND status = 'ACTIVE'`, p.Tenant, toRevoke, now, p.ID); err != nil {
				return err
			}
			// Unused reservations under the subtree, in permit order.
			prow, err := tx.Query(ctx, `SELECT i.permit_id, i.amount_minor FROM steelmatter.issuances i
				JOIN steelmatter.operation_grants og ON og.tenant_id = i.tenant_id AND og.op_ref = i.operation_id
				WHERE i.tenant_id = $1 AND og.grant_id = ANY($2) AND i.status IN ('UNSIGNED', 'ACTIVE') ORDER BY i.permit_id FOR UPDATE OF i`, p.Tenant, subtree)
			if err != nil {
				return err
			}
			for prow.Next() {
				var id string
				var amt int64
				if err := prow.Scan(&id, &amt); err != nil {
					prow.Close()
					return err
				}
				v.ReleasedPermitIDs = append(v.ReleasedPermitIDs, id)
				v.ReleasedMinor += amt
			}
			prow.Close()
			if err := prow.Err(); err != nil {
				return err
			}
			if len(v.ReleasedPermitIDs) > 0 {
				if _, err := tx.Exec(ctx, `UPDATE steelmatter.issuances SET status = 'RELEASED', release_reason = 'REVOKED', released_at = clock_timestamp()
					WHERE tenant_id = $1 AND permit_id = ANY($2)`, p.Tenant, v.ReleasedPermitIDs); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE steelmatter.mandates SET reserved_minor = reserved_minor - $3, available_minor = available_minor + $3
					WHERE tenant_id = $1 AND mandate_id = $2`, p.Tenant, mandateID, v.ReleasedMinor); err != nil {
					return err
				}
				if err := releasePoolHoldsForPermits(ctx, tx, p.Tenant, v.ReleasedPermitIDs, "issuance released: REVOKED (grant)", p.ID); err != nil {
					return err
				}
			}
			payload, _ := json.Marshal(map[string]any{"grant_id": grantID, "revoked_grant_ids": toRevoke, "owner": p.ID,
				"released_minor": v.ReleasedMinor, "released_permit_ids": v.ReleasedPermitIDs})
			if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.outbox (event_id, tenant_id, event_type, aggregate_id, payload, created_at)
				VALUES ($1, $2, 'grant.revoked', $3, $4, $5)`, newID("evt"), p.Tenant, grantID, payload, now); err != nil {
				return err
			}
			v.RevokedGrantIDs = toRevoke
		}
		// In-flight operations under the subtree: never sent again, settled
		// by lookup and fence only; their backoff is cleared.
		frow, err := tx.Query(ctx, `SELECT d.op_ref FROM steelmatter.dispatches d JOIN steelmatter.operation_grants og
			ON og.tenant_id = d.tenant_id AND og.op_ref = d.op_ref WHERE d.tenant_id = $1 AND og.grant_id = ANY($2) AND d.status IN ('PENDING', 'UNRESOLVED') ORDER BY d.op_ref`,
			p.Tenant, subtree)
		if err != nil {
			return err
		}
		for frow.Next() {
			var op string
			if err := frow.Scan(&op); err != nil {
				frow.Close()
				return err
			}
			v.InFlight = append(v.InFlight, op)
		}
		frow.Close()
		if err := frow.Err(); err != nil {
			return err
		}
		if len(v.InFlight) > 0 {
			if _, err := tx.Exec(ctx, `UPDATE steelmatter.worker_backoff SET resolved_at = clock_timestamp()
				WHERE worker = 'settle' AND tenant_id = $1 AND record_id = ANY($2) AND resolved_at IS NULL`, p.Tenant, v.InFlight); err != nil {
				return err
			}
		}
		var revokedAt *time.Time
		if err := tx.QueryRow(ctx, `SELECT status, revoked_at FROM steelmatter.grants WHERE tenant_id = $1 AND grant_id = $2`, p.Tenant, grantID).Scan(&v.Status, &revokedAt); err != nil {
			return err
		}
		if revokedAt != nil {
			v.RevokedAt = ts(*revokedAt)
		}
		return tx.QueryRow(ctx, `SELECT limit_minor, available_minor, reserved_minor, committed_minor, unresolved_minor FROM steelmatter.mandates
			WHERE tenant_id = $1 AND mandate_id = $2`, p.Tenant, mandateID).
			Scan(&v.Buckets.LimitMinor, &v.Buckets.AvailableMinor, &v.Buckets.ReservedMinor, &v.Buckets.CommittedMinor, &v.Buckets.UnresolvedMinor)
	})
	if err != nil {
		return nil, err
	}
	e.settleNow(ctx, p.Tenant, v.InFlight)
	return &v, nil
}
