// Request and response types for the Steelmatter R0 API. They mirror
// api/openapi.yaml (closed schemas) and the five payload schemas in schemas/.
// test/contract.test.ts keeps the enumerations equal to the OpenAPI document.
//
// Money and quantities are integer paise / units as JavaScript numbers. The
// API bounds every integer to 2^53-1, so numbers are exact; pass integers only.

/** Restricted ASCII identifier: ^[A-Za-z0-9][A-Za-z0-9._:-]*$, 1..128 bytes. */
export type Identifier = string;
/** Lowercase SHA-256 hex. */
export type Digest = string;
/** RFC 3339 UTC, whole seconds, Z suffix: YYYY-MM-DDTHH:MM:SSZ. */
export type Timestamp = string;
/** Compact JWS (SM-JWS-ES256-1). */
export type CompactJWS = string;

export const SCHEMA_VERSION = '1';
export const CRYPTO_PROFILE = 'SM-JWS-ES256-1';
export const CURRENCY = 'INR';
export const OPERATION = 'purchase_order.issue';

export type Currency = typeof CURRENCY;

// ---- error and deny codes (core/httpapi/codes.go) ----

export const ERROR_CODES = [
  'ACTION_CHANGED', 'ACTOR_ASSIGNMENT_INVALID', 'ACTOR_MISMATCH', 'ADAPTER_UNSUPPORTED', 'ALREADY_COMMITTED',
  'AMENDMENT_ID_CONFLICT', 'AMOUNT_MISMATCH', 'APPROVAL_REQUIRED', 'APPROVAL_STALE', 'ARITHMETIC_OVERFLOW', 'ASSESSMENT_CONFLICT', 'AUDIENCE_MISMATCH', 'AUTHORITY_REVOKED',
  'CAPACITY_BELOW_EXPOSURE', 'CAPACITY_EXHAUSTED', 'CEILING_EXCEEDED', 'CLOCK_UNHEALTHY', 'CONTAINED', 'DELIVERY_REVISION_STALE', 'DUPLICATE_KEY', 'DUPLICATE_LINE_ITEM', 'FORBIDDEN', 'GRANT_REQUEST_CONFLICT', 'GRANT_SCOPE_EXCEEDS_PARENT', 'INTERNAL_ERROR', 'INVALID_ENCODING',
  'INVALID_JSON', 'INVALID_TIMESTAMP', 'INVALID_TIME_RANGE', 'JWS_ALG_UNSUPPORTED', 'JWS_HEADER_UNSUPPORTED',
  'JWS_KEY_UNTRUSTED', 'JWS_MALFORMED', 'JWS_PAYLOAD_NOT_CANONICAL', 'JWS_SIGNATURE_INVALID', 'JWS_TYPE_MISMATCH',
  'LINES_NOT_CANONICAL', 'MANDATE_EXPIRED', 'NON_INTEGER_NUMBER', 'NOT_FOUND', 'NUMBER_OUT_OF_RANGE',
  'OBSERVATION_INCONSISTENT', 'PAYLOAD_TOO_LARGE', 'PERMIT_EXPIRED', 'PERMIT_NOT_ACTIVE', 'POLICY_DENIED', 'POOL_REQUEST_CONFLICT', 'RATE_LIMITED',
  'RETRIES_EXHAUSTED', 'REVISION_STALE', 'SCHEMA_VIOLATION', 'SERVICE_UNAVAILABLE', 'SOURCE_CONFLICT',
  'SUPPLIER_REVISION_STALE', 'SUPPLIER_UNAVAILABLE', 'UNAUTHENTICATED', 'UNKNOWN_FIELD', 'UNSUPPORTED_CURRENCY',
  'UNSUPPORTED_PROFILE', 'UNSUPPORTED_VERSION',
] as const;
export type ErrorCode = (typeof ERROR_CODES)[number];

/**
 * The one HTTP status each error code is sent with (core/httpapi/codes.go, the
 * single source; contract.test.ts keeps this equal to it). An envelope whose
 * status and code disagree is outside the contract.
 */
export const ERROR_STATUS: Readonly<Record<ErrorCode, number>> = {
  ACTION_CHANGED: 409, ACTOR_ASSIGNMENT_INVALID: 422, ACTOR_MISMATCH: 403, ADAPTER_UNSUPPORTED: 422,
  ALREADY_COMMITTED: 409, AMENDMENT_ID_CONFLICT: 409, AMOUNT_MISMATCH: 400, APPROVAL_REQUIRED: 403, APPROVAL_STALE: 403,
  ARITHMETIC_OVERFLOW: 400, ASSESSMENT_CONFLICT: 409,
  AUDIENCE_MISMATCH: 403, AUTHORITY_REVOKED: 403, CAPACITY_BELOW_EXPOSURE: 409, CAPACITY_EXHAUSTED: 403, CEILING_EXCEEDED: 403, CLOCK_UNHEALTHY: 503, CONTAINED: 403, DELIVERY_REVISION_STALE: 409, DUPLICATE_KEY: 400, DUPLICATE_LINE_ITEM: 400,
  FORBIDDEN: 403, GRANT_REQUEST_CONFLICT: 409, GRANT_SCOPE_EXCEEDS_PARENT: 422, INTERNAL_ERROR: 500, INVALID_ENCODING: 400, INVALID_JSON: 400, INVALID_TIMESTAMP: 400,
  INVALID_TIME_RANGE: 400, JWS_ALG_UNSUPPORTED: 400, JWS_HEADER_UNSUPPORTED: 400, JWS_KEY_UNTRUSTED: 403,
  JWS_MALFORMED: 400, JWS_PAYLOAD_NOT_CANONICAL: 400, JWS_SIGNATURE_INVALID: 403, JWS_TYPE_MISMATCH: 400,
  LINES_NOT_CANONICAL: 400, MANDATE_EXPIRED: 403, NON_INTEGER_NUMBER: 400, NOT_FOUND: 404, NUMBER_OUT_OF_RANGE: 400,
  OBSERVATION_INCONSISTENT: 400, PAYLOAD_TOO_LARGE: 400, PERMIT_EXPIRED: 403, PERMIT_NOT_ACTIVE: 409, POLICY_DENIED: 403, POOL_REQUEST_CONFLICT: 409,
  RATE_LIMITED: 429, RETRIES_EXHAUSTED: 503, REVISION_STALE: 409, SCHEMA_VIOLATION: 400, SERVICE_UNAVAILABLE: 503,
  SOURCE_CONFLICT: 409, SUPPLIER_REVISION_STALE: 409, SUPPLIER_UNAVAILABLE: 422, UNAUTHENTICATED: 401,
  UNKNOWN_FIELD: 400, UNSUPPORTED_CURRENCY: 422, UNSUPPORTED_PROFILE: 422, UNSUPPORTED_VERSION: 422,
};

export const DENY_REASONS = [
  'APPROVAL_REQUIRED', 'APPROVAL_STALE', 'AUTHORITY_REVOKED', 'CAPACITY_EXHAUSTED', 'CEILING_EXCEEDED', 'DELIVERY_NOT_PERMITTED', 'MANDATE_EXPIRED', 'POLICY_DENIED', 'SUPPLIER_NOT_PERMITTED',
] as const;
export type DenyReason = (typeof DENY_REASONS)[number];

/** The document 03 error envelope. */
export interface ErrorBody {
  error_code: ErrorCode;
  message: string;
  request_id: string;
  retryable: boolean;
  operation_id?: Identifier;
}

// ---- payloads (schemas/*.schema.json) ----

export interface Line {
  item_id: Identifier;
  quantity: number;
  /** Per unit_id (the product's base unit when absent), before tax. */
  unit_price_minor: number;
  /** D1 v1.4: the authorised unit of quantity; never converted. */
  unit_id?: Identifier;
  /** D1 v1.4: the authorised taxes on the line (1..10, sorted by the server). */
  tax_ids?: Identifier[];
}

export interface MandatePayload {
  schema_version: typeof SCHEMA_VERSION;
  crypto_profile: typeof CRYPTO_PROFILE;
  mandate_id: Identifier;
  tenant_id: Identifier;
  issuer_id: Identifier;
  revision: number;
  control_epoch: number;
  actor_ids: Identifier[];
  audience: Identifier;
  operation: ActionKindId;
  supplier_ids: Identifier[];
  delivery_ids: Identifier[];
  currency: Currency;
  limit_minor: number;
  issued_at: Timestamp;
  expires_at: Timestamp;
}

/** Registered action kinds (Module 1 §5E); GET /v1/action-kinds says which this deployment executes. */
export type ActionKindId = 'purchase_order.issue' | 'service.restart' | 'software.deploy' | 'code.merge' | 'file.deliver' | 'ai.allowance' | 'billing.credit' | 'credential.rotate';

/** The canonical service.restart action: digested in its own domain, so a purchase permit never authorises it. */
export interface RestartActionPayload {
  schema_version: typeof SCHEMA_VERSION;
  crypto_profile: typeof CRYPTO_PROFILE;
  kind: 'service.restart';
  tenant_id: Identifier;
  instruction_id: Identifier;
  action_revision: number;
  actor_id: Identifier;
  audience: Identifier;
  service: Identifier;
  /** The destination's protected revision of the service definition when authorised. */
  service_revision: number;
  environment: Identifier;
  region: Identifier;
  /** The destination's protected revision of the region definition when authorised. */
  region_revision: number;
  window_from: Timestamp;
  window_until: Timestamp;
  require_other_region_serving: boolean;
}

/** Material fields an issuer may propose for a software.deploy. The revisions and the running base are server-owned. */
export interface ProposedDeploy {
  profile_version: 1;
  repository_id: Identifier;
  /** The full 40-character source revision the artefact was built from. */
  source_revision: string;
  /** An immutable artefact digest ("sha256:" and 64 hex characters); a tag is refused. */
  artifact_digest: string;
  service_id: Identifier;
  environment_id: Identifier;
  region_id: Identifier;
  /** The rollout this one replaces. Omit to use the running rollout; a stated value that is no longer running is refused. */
  expected_base_rollout?: Identifier;
  strategy: 'rolling' | 'recreate';
  max_unavailable: number;
}

/** The canonical software.deploy action: digested in its own domain, so no other kind's permit or approval authorises it. */
export interface DeployActionPayload extends Required<ProposedDeploy> {
  schema_version: typeof SCHEMA_VERSION;
  crypto_profile: typeof CRYPTO_PROFILE;
  kind: 'software.deploy';
  tenant_id: Identifier;
  instruction_id: Identifier;
  action_revision: number;
  actor_id: Identifier;
  audience: Identifier;
  /** The destination's protected revisions when authorised; the region's moves with every accepted rollout. */
  service_revision: number;
  region_revision: number;
  /** The artefact the destination's observer reported as running when the action was built. */
  base_artifact_digest: string;
}

/** The canonical action of any kind. Present it to dispatch or admitOperation exactly as returned. */
export type ActionPayload = PurchaseActionPayload | RestartActionPayload | DeployActionPayload;

/** The canonical purchase action. */
export interface PurchaseActionPayload {
  schema_version: typeof SCHEMA_VERSION;
  crypto_profile: typeof CRYPTO_PROFILE;
  tenant_id: Identifier;
  instruction_id: Identifier;
  action_revision: number;
  actor_id: Identifier;
  audience: Identifier;
  operation: typeof OPERATION;
  supplier_id: Identifier;
  supplier_revision: number;
  delivery_id: Identifier;
  currency: Currency;
  lines: Line[];
  /** The full total including tax: the amount held. */
  amount_minor: number;
  /** D1 v1.4: present together when the action is taxed; amount_minor = untaxed + tax. */
  amount_untaxed_minor?: number;
  tax_minor?: number;
  /** D1 v1.4: the destination's protected delivery address revision when authorised. */
  delivery_revision?: number;
}

export interface PermitPayload {
  schema_version: typeof SCHEMA_VERSION;
  crypto_profile: typeof CRYPTO_PROFILE;
  permit_id: Identifier;
  reservation_id: Identifier;
  operation_id: Identifier;
  tenant_id: Identifier;
  instruction_id: Identifier;
  action_revision: number;
  action_digest: Digest;
  mandate_id: Identifier;
  mandate_revision: number;
  mandate_digest: Digest;
  control_epoch: number;
  actor_id: Identifier;
  audience: Identifier;
  currency: Currency;
  amount_minor: number;
  issued_at: Timestamp;
  expires_at: Timestamp;
}

// ---- mandates ----

/** tenant, owner, mandate_id, revision, control_epoch and issued_at are server-owned. */
export interface MandateCreateRequest {
  kind?: ActionKindId;
  actor_ids: Identifier[];
  audience: Identifier;
  supplier_ids: Identifier[];
  delivery_ids: Identifier[];
  currency: Currency;
  limit_minor: number;
  expires_at: Timestamp;
}

/** limit = available + reserved + committed + unresolved, all integer paise. */
export interface Buckets {
  limit_minor: number;
  available_minor: number;
  reserved_minor: number;
  committed_minor: number;
  unresolved_minor: number;
}

export interface MandateResponse {
  mandate: MandatePayload;
  mandate_digest: Digest;
  mandate_jws: CompactJWS;
  status: 'ACTIVE' | 'REVOKED';
  buckets: Buckets;
}

export interface RevokeResponse {
  mandate_id: Identifier;
  status: 'REVOKED';
  control_epoch: number;
  revoked_at: Timestamp;
  buckets: Buckets;
  /** R1 operations dispatched before the revocation and still PENDING or UNRESOLVED; their amount stays held until settled. */
  in_flight: Identifier[];
}

// ---- instructions ----

/** Material fields an issuer may propose for a service.restart; the service and region revisions are server-owned. */
export interface ProposedRestart {
  service: Identifier;
  environment: Identifier;
  region: Identifier;
  window_from: Timestamp;
  window_until: Timestamp;
  require_other_region_serving: boolean;
}

/** Material fields an issuer may propose; server-owned fields are rejected. */
export interface ProposedAction {
  supplier_id: Identifier;
  delivery_id: Identifier;
  currency: Currency;
  lines: Line[];
  /**
   * D1 v1.4: required when any line has tax_ids, refused otherwise. The
   * destination recomputes it at create and refuses any difference.
   */
  tax_minor?: number;
}

/** The material of one kind: a purchase proposal (the default kind) or a restart proposal. */
export type ProposalOfKind =
  | { kind?: 'purchase_order.issue'; proposed_action: ProposedAction; restart?: never; material?: never }
  | { kind: 'service.restart'; restart: ProposedRestart; proposed_action?: never; material?: never }
  | { kind: 'software.deploy'; material: ProposedDeploy; proposed_action?: never; restart?: never };

export type InstructionCreateRequest = {
  source_system: Identifier;
  source_record_id: Identifier;
  mandate_id: Identifier;
  /** Correlation only; never part of identity or idempotency. */
  client_request_id?: Identifier;
  /** Module 1 §5C: the delegated grant under the mandate; part of the request identity. */
  grant_id?: Identifier;
  /** Build specification B11: an earlier operation this instruction reverses; part of the request identity. */
  reverses_op_ref?: Identifier;
} & ProposalOfKind;

export interface InstructionResponse {
  instruction_id: Identifier;
  source_system: Identifier;
  source_record_id: Identifier;
  mandate_id: Identifier;
  actor_id: Identifier;
  action_revision: number;
  action: ActionPayload;
  action_digest: Digest;
  /** SUPERSEDED: recovery replaced this instruction with superseded_by. */
  status: 'OPEN' | 'COMMITTED' | 'SUPERSEDED';
  superseded_by?: Identifier;
  /** Module 1 §5C: the delegated grant the instruction was placed under, if any. */
  grant_id?: Identifier;
  /** Build specification B11: the earlier operation this instruction reverses, if any. */
  reverses_op_ref?: Identifier;
}

export type AmendmentRequest = {
  amendment_id: Identifier;
  expected_action_revision: number;
} & ProposalOfKind;

export interface AmendmentResponse {
  amendment_id: Identifier;
  instruction_id: Identifier;
  previous_action_revision: number;
  action_revision: number;
  action: ActionPayload;
  action_digest: Digest;
  invalidated_permit_ids: Identifier[];
  released_minor: number;
  /** CURRENT while action_revision is live; SUPERSEDED once a later amendment replaced it. */
  status: 'CURRENT' | 'SUPERSEDED';
  effective: boolean;
  current_action_revision: number;
}

// ---- actions ----

export interface EvaluateRequest {
  instruction_id: Identifier;
  action_revision: number;
}

export interface PermitIssued {
  decision: 'PERMIT_ISSUED';
  permit: PermitPayload;
  permit_jws: CompactJWS;
  permit_digest: Digest;
  action: ActionPayload;
  action_digest: Digest;
}

/** A policy denial: HTTP 200 with a reason, never an error. */
export interface Denied {
  decision: 'DENY';
  reason: DenyReason;
  message: string;
  instruction_id: Identifier;
  action_revision: number;
}

export type EvaluateResponse = PermitIssued | Denied;

export interface SimulationResult {
  simulation: true;
  decision: 'PERMIT_WOULD_ISSUE' | 'DENY';
  reason?: DenyReason;
}

// ---- operations ----

/** The exact permitted action and its permit. There is no destination field. */
export interface OperationRequest {
  action: ActionPayload;
  permit_jws: CompactJWS;
}

export interface TargetRef {
  adapter_id: Identifier;
  order_id: Identifier;
}

export interface OperationResult {
  operation_id: Identifier;
  instruction_id: Identifier;
  action_revision: number;
  action_digest: Digest;
  execution: 'COMMITTED';
  obligation_id: Identifier;
  target_ref: TargetRef;
  committed_at: Timestamp;
}

export type AuthorisationStatus = 'PERMITTED' | 'DENIED' | 'REVOKED' | 'EXPIRED';
/**
 * COMMITTED is the only success value. R1 dispatched operations may also be
 * PENDING (dispatch recorded, send in progress), UNRESOLVED (outcome unknown;
 * lookup and fence in progress), FENCED (destination proved no order;
 * allowance released), MISMATCH (an order exists but differs; held) or HELD
 * (blocked over an earlier create attempt whose outcome is not established;
 * held for an operator finding).
 */
export type ExecutionStatus = 'NOT_ADMITTED' | 'PENDING' | 'UNRESOLVED' | 'COMMITTED' | 'FENCED' | 'MISMATCH' | 'HELD' | 'REJECTED';
export type ObservationStatus = 'NOT_OBSERVED' | 'MATCH' | 'MISMATCH' | 'INSUFFICIENT_EVIDENCE';
export type EvidenceStatus = 'PENDING' | 'AVAILABLE' | 'INVALID';

/** Four independent status fields (document 03). */
export interface OperationStatus {
  operation_id: Identifier;
  instruction_id: Identifier;
  authorisation: AuthorisationStatus;
  execution: ExecutionStatus;
  observation: ObservationStatus;
  evidence: EvidenceStatus;
  target_ref?: TargetRef;
}

export interface ReconcileResult {
  operation_id: Identifier;
  state: 'QUEUED' | 'RESOLVED';
  observation: ObservationStatus;
}

/**
 * Signed records exactly as issued, the action they bind and the service's
 * linkage claims. No trust anchors: verify with @irontrex/steelmatter-verifier
 * and your own trust store; do not trust `evidence` or `links` on their own.
 */
export interface EvidenceBundle {
  operation_id: Identifier;
  evidence: EvidenceStatus;
  action: ActionPayload;
  records: {
    mandate_jws?: CompactJWS;
    permit_jws?: CompactJWS;
    execution_jws?: CompactJWS;
    observation_jws?: CompactJWS;
    /** Module 1 control record (SM-CONTROL+JWS); absent until built and signed. */
    control_jws?: CompactJWS;
    /** Build specification B11 flight record (SM-FLIGHT+JWS); present only when the deployment records one. */
    flight_jws?: CompactJWS;
  };
  links: {
    instruction_id: Identifier;
    action_digest: Digest;
    mandate_digest?: Digest;
    permit_digest?: Digest;
    execution_digest?: Digest;
    control_digest?: Digest;
    flight_digest?: Digest;
    obligation_id?: Identifier;
  };
  /** The unsigned materials of the flight record's entries by entry number, and those withheld from this export. */
  flight?: { materials: Record<string, Record<string, unknown>>; omitted: { seq: number; type: string; reason: string }[] };
  incomplete: string[];
}

// ---- adapters ----

export interface AdapterAssurance {
  adapter_id: Identifier;
  version: string;
  simulation: boolean;
  supported_operations: (typeof OPERATION)[];
  supported_paths: string[];
  limitations: string[];
  test_references: string[];
}

// ---- R1 dispatches, repairs and recovery ----

export type DispatchExecution = 'PENDING' | 'UNRESOLVED' | 'COMMITTED' | 'FENCED' | 'MISMATCH' | 'HELD';

/** Stored state of an R1 dispatched operation (op_ref = the permit's operation ID). */
export interface DispatchResult {
  op_ref: Identifier;
  instruction_id: Identifier;
  action_revision: number;
  action_digest: Digest;
  execution: DispatchExecution;
  last_outcome?: string;
  destination_order?: string;
  /** A committed order that changed at the destination afterwards; the amount stays committed. */
  flag?: 'ORDER_MISSING_AFTER_RESTORE' | 'ORDER_DELETED_AT_DESTINATION' | 'ORDER_CHANGED_AT_DESTINATION';
}

export interface FindingRequest {
  finding: string;
  evidence_ref: string;
}

export interface AdoptConflictRequest {
  evidence_ref: string;
  note: string;
}

export interface ConflictResolution {
  op_ref: Identifier;
  instruction_id: Identifier;
  superseded_instruction?: Identifier;
  operations: Identifier[];
  rebuilt: boolean;
  finding_seqs: number[];
}

export interface FindingResult {
  op_ref: Identifier;
  anchor_seq: number;
}

/**
 * COMMIT or RELEASE move a HELD or MISMATCH amount. RELEASE is refused while
 * the recovery anchor records a create attempt (R1 decision 3). ANCHOR_REPAIR
 * re-appends a missing anchor intent and moves no budget (R1 decision 4).
 */
export type RepairOutcome = 'COMMIT' | 'RELEASE' | 'ANCHOR_REPAIR';

export interface RepairRequest {
  outcome: RepairOutcome;
  evidence_ref: string;
  summary?: string;
}

export interface ReviewRequest {
  approved: boolean;
  note?: string;
}

export interface RepairResult {
  op_ref: Identifier;
  repair_id: Identifier;
  outcome?: RepairOutcome;
  approved?: boolean;
}

/** One approver's decision on the exact current action revision (T17-T19). */
export interface ApprovalRequest {
  action_revision: number;
  action_digest: string;
  approved: boolean;
  note?: string;
  /** Module 1 §5B: binds the decision to the review facts shown (review view policy.review_token). */
  review_token?: string;
}

export interface ApprovalResult {
  approval_id: Identifier;
  instruction_id: Identifier;
  action_revision: number;
  action_digest: string;
  decision: 'APPROVED' | 'REJECTED';
  approver_id: Identifier;
}

/** Confirms a prepared and reviewed ANCHOR_REPAIR (three different people). */
export interface AnchorRepairRequest {
  repair_id: Identifier;
}

export interface AnchorRepairResult {
  op_ref: Identifier;
  repair_id: Identifier;
  repaired: true;
}

/** The instance write switch, read from the recovery anchor. */
export interface WriteState {
  enabled: boolean;
  generation: number;
  reason: string;
  baseline_seq: number;
}

export type RestoreSignalCode = 'ENGINE_MISSING_OPERATION' | 'ANCHOR_MISSING_OPERATION' | 'ENGINE_STATUS_BEHIND' | 'DESTINATION_BEHIND'
  | 'UNKNOWN_DESTINATION_OPERATION' | 'COMMITTED_ORDER_MISSING' | 'CLOCK_SKEW';

export interface RestoreSignal {
  code: RestoreSignalCode;
  tenant_id?: Identifier;
  op_ref?: Identifier;
  detail: string;
}

export interface RestoreReport {
  signals: RestoreSignal[];
  /** True when this check turned writes off. */
  writes_disabled: boolean;
  write_state: WriteState;
  /** Committed operations flagged because their order was deleted at the destination; they stay committed. */
  flagged: Identifier[];
  /** Dispatch intents whose engine commit never happened (not a restore); the client may retry. */
  unconfirmed: Identifier[];
}

export interface ReconcileReport {
  recreated: Identifier[];
  from_odoo: Identifier[];
  flagged: Identifier[];
  refenced: Identifier[];
  /** "op_ref=STATUS" for each operation this pass brought to a final state. */
  settled: string[];
  problems: string[];
  /** Dispatch intents whose engine commit never happened; left for the client to retry. */
  unconfirmed: Identifier[];
  /** False when the pass stopped at its time budget; run reconciliation again. */
  complete: boolean;
}

export type GateCheckName = 'WRITES_ALREADY_ON' | 'ALL_READABLE' | 'ALL_OPERATIONS_PRESENT' | 'NONE_PENDING_OR_UNRESOLVED' | 'HELD_RULE'
  | 'BUCKETS_RECONCILE' | 'ANCHOR_NOT_BEHIND' | 'NO_UNEXPLAINED_SIGNALS' | 'CLOCKS_AGREE';

export interface GateCheck {
  name: GateCheckName;
  passed: boolean;
  detail?: string;
}

export interface GateReport {
  checks: GateCheck[];
  passed: boolean;
  resumed: boolean;
  write_state: WriteState;
}

// ---- Module 1 §5A read projections for Module 2 ----

/** The readable material action; the digest is supporting evidence, not the explanation. */
export interface MaterialView {
  /** The action kind (Module 1 §5E); restart carries a service.restart's material and the purchase fields are absent. */
  kind: ActionKindId;
  restart?: RestartActionPayload;
  /** The material fields of an action profile kind (software.deploy), envelope excluded. */
  material?: Record<string, unknown>;
  operation: ActionKindId;
  supplier_id?: Identifier;
  supplier_revision?: number;
  delivery_id?: Identifier;
  delivery_revision?: number;
  currency: Currency;
  lines: Line[];
  amount_untaxed_minor?: number;
  tax_minor?: number;
  amount_minor: number;
}

export type ApprovalState = 'NOT_REQUIRED' | 'PENDING' | 'APPROVED' | 'REJECTED' | 'STALE';

export interface ApprovalObligation {
  required: boolean;
  threshold_minor?: number;
  state: ApprovalState;
  reason?: string;
}

export interface DecisionView {
  approval_id: Identifier;
  decision: 'APPROVED' | 'REJECTED';
  approver_id: Identifier;
  action_digest: Digest;
  supplier_revision: number;
  mandate_revision: number;
  control_epoch: number;
  decided_at: Timestamp;
  note?: string;
}

export type ReservationState = 'NONE' | 'HELD' | 'CONSUMED' | 'RELEASED';

/** This operation's own allocation, never the mandate's total. */
export interface ReservationView {
  state: ReservationState;
  amount_minor: number;
  unit: Currency;
  permit_id?: Identifier;
  operation_id?: Identifier;
}

export type ReviewAction = 'APPROVE' | 'REJECT' | 'WITHDRAW' | 'EVALUATE' | 'AMEND';

/** GET /v1/instructions/{instruction_id}/review: what a person sees before deciding. */
export interface ReviewView {
  instruction_id: Identifier;
  /** Absent for the assigned actor (source fields are redacted by role). */
  source_system?: Identifier;
  source_record_id?: Identifier;
  mandate_id: Identifier;
  actor_id: Identifier;
  action_revision: number;
  action_digest: Digest;
  status: 'OPEN' | 'COMMITTED' | 'SUPERSEDED';
  material: MaterialView;
  currency: Currency;
  amount_minor: number;
  approval: ApprovalObligation;
  latest_decision?: DecisionView;
  reservation: ReservationView;
  execution: 'NOT_ADMITTED' | DispatchExecution;
  /** Advertised only; every mutation endpoint rechecks eligibility. */
  permitted_actions: ReviewAction[];
  /** The active policy's decision as evaluation would take it now; absent when no policy is active. */
  policy?: PolicyView;
  /** The earlier operation this instruction reverses; absent when it reverses nothing. */
  reverses_op_ref?: Identifier;
  as_of: Timestamp;
}

export interface ExposureView {
  state: 'HELD' | 'CONSUMED' | 'RELEASED';
  /** The reserved ceiling; it never changes. */
  amount_minor: number;
  unit: Currency;
  /** What the settlement charged; may be below amount_minor for a metered action. Absent while held. */
  committed_minor?: number;
  /** What the settlement returned. Absent while held. */
  released_minor?: number;
  /** FINAL_CHARGE: the settlement recorded the split it applied; CEILING: none was recorded and the whole reservation moved. Absent while held. */
  settlement?: 'FINAL_CHARGE' | 'CEILING';
  /** A metered operation committed at its whole ceiling with no provider charge recorded; the record is shown as it stands. */
  discrepancy?: 'METERED_COMMITTED_AT_CEILING_WITHOUT_CHARGE';
}

/**
 * The proof a COMMIT repair of a metered operation rests on: the charge the service read in the
 * provider's record, bound to tenant, operation, route, unit and the record's digest. Read at
 * preparation and again at confirmation; a difference refuses the confirmation (PROOF_CHANGED).
 */
export interface ChargeProof {
  tenant_id: Identifier;
  op_ref: Identifier;
  route: string;
  kind: string;
  unit: Currency;
  exposure_minor: number;
  charge_minor: number;
  released_minor: number;
  record_id: string;
  record_digest: string;
}

export interface RepairView {
  repair_id: Identifier;
  outcome: RepairOutcome;
  prepared_by: Identifier;
  reviewed_by?: Identifier;
  approved?: boolean;
  confirmed_by?: Identifier;
  applied: boolean;
  /** Present for a COMMIT repair of a metered operation. */
  charge?: ChargeProof;
}

export type ReconciliationCase = 'NOT_NEEDED' | 'PENDING' | 'INVESTIGATING' | 'RESOLVED';

export interface ReconciliationView {
  case: ReconciliationCase;
  findings: number;
  repairs: RepairView[];
}

export interface ObservationView {
  status: ObservationStatus;
  observed_at: Timestamp;
  recorded_at: Timestamp;
}

/** One destination order line as the connector reported it (D1 Line). */
export interface DestinationLine {
  item_ref: string;
  quantity: number;
  unit_price_minor: number;
  unit_ref?: string;
  tax_refs?: string[];
}

/** The destination order facts recorded at commit (D1 Order). */
/** Module 1 §5E: the destination's record of a non-purchase effect (a restart job). */
export interface DestinationRecord {
  service?: Identifier;
  service_revision?: number;
  region?: Identifier;
  region_revision?: number;
  environment?: Identifier;
  job_id?: string;
  state?: string;
  healthy?: boolean;
  old_pid?: number;
  new_pid?: number;
}

export interface DestinationOrder {
  /** Module 1 §5E: present for a non-purchase kind, with the kind's record. */
  kind?: ActionKindId;
  record?: DestinationRecord;
  supplier_revision: number;
  id: string;
  state: string;
  company_ref: string;
  delivery_ref: string;
  supplier_ref: string;
  lines: DestinationLine[];
  amount_minor: number;
  currency: string;
  permit_digest: string;
  amount_untaxed_minor: number;
  tax_minor: number;
  delivery_revision: number;
}

export type DispatchCommand = 'SETTLE' | 'RECORD_FINDING' | 'PREPARE_REPAIR' | 'REVIEW_REPAIR' | 'CONFIRM_REPAIR';

/** GET /v1/dispatches/{op_ref}/detail: the investigation view. Unknown facts are explicit. */
export interface DispatchDetail {
  op_ref: Identifier;
  instruction_id: Identifier;
  source_system: Identifier;
  source_record_id: Identifier;
  mandate_id: Identifier;
  action_revision: number;
  action_digest: Digest;
  material: MaterialView;
  execution: DispatchExecution;
  last_outcome?: string;
  destination_order?: string;
  destination_facts?: DestinationOrder;
  /** M1-T15: on a MISMATCH, the classified reason and every destination row reported, none selected as success. */
  conflict?: { reason: string; rows: DestinationOrder[] };
  flag?: DispatchResult['flag'];
  attempts: number;
  admitted_at?: Timestamp;
  created_at: Timestamp;
  updated_at: Timestamp;
  settled_at?: Timestamp;
  exposure: ExposureView;
  reconciliation: ReconciliationView;
  latest_observation?: ObservationView;
  /** The decision the operation was admitted under; absent without an active policy. */
  policy?: PolicyView;
  /** Approval status, separate from the policy outcome: the latest decision on the admitted revision; absent when none was recorded. */
  approval?: DecisionView;
  /** True when that decision was recorded after admission; it did not govern the admission. */
  approval_after_admission?: boolean;
  /** Present while the operation is not settled: what the engine can establish, what is missing and the next supported steps. */
  recovery?: RecoveryView;
  evidence: EvidenceStatus;
  /** Advertised only; every command endpoint rechecks eligibility. */
  permitted_commands: DispatchCommand[];
  /** Evidence that is missing or unreadable (for example anchor_unavailable, execution_jws, observation). */
  omitted_evidence: string[];
  as_of: Timestamp;
}

export interface DispatchListItem extends DispatchResult {
  amount_minor: number;
  created_at: Timestamp;
}

/** GET /v1/dispatches: one page, newest first, stable (created_at, op_ref) order. */
export interface DispatchList {
  items: DispatchListItem[];
  /** Present when the page is full and continues; bound to the tenant and filter set. */
  next_cursor?: string;
  as_of: Timestamp;
}

export interface DispatchListQuery {
  execution?: DispatchExecution;
  /** 1..100; default 50. */
  limit?: number;
  cursor?: string;
}

// ---- Module 1 §5B policy and assessments ----

export type PolicyOutcome = 'ALLOW' | 'REQUIRE_APPROVAL' | 'DENY';
export type PolicyIntelligence = 'DISABLED' | 'REQUIRED' | 'ADVISORY';
export type PolicyObligation = 'INDEPENDENT_REVIEW';

export interface PolicyCondition {
  reason_code?: Identifier;
  check_failed?: Identifier;
  amount_above_minor?: number;
  supplier_in?: Identifier[];
}

export interface PolicyRule {
  id: Identifier;
  when: PolicyCondition;
  outcome: PolicyOutcome;
  obligation?: PolicyObligation;
}

/** Rules language version 1 (core/policy). DENY outranks REQUIRE_APPROVAL outranks ALLOW. */
export interface PolicyRules {
  version: 1;
  intelligence: PolicyIntelligence;
  profile_version?: Identifier;
  required_checks?: Identifier[];
  advisory_checks?: Identifier[];
  max_age_seconds?: number;
  allowed_modes?: 'ENFORCE'[];
  rules?: PolicyRule[];
  default: PolicyOutcome;
  advisory_fallback?: 'ALLOW' | 'REQUIRE_APPROVAL';
}

export interface PolicyPublishRequest {
  route_id: Identifier;
  /** The revision currently active; 0 when none. */
  expected_revision: number;
  rules: PolicyRules;
  reason?: string;
}

export interface PolicyVersion {
  route_id: Identifier;
  revision: number;
  previous_revision: number;
  rules: PolicyRules;
  rules_digest: Digest;
  issued_by: Identifier;
  reason?: string;
  effective_at: Timestamp;
  active: boolean;
}

export interface CheckResult {
  name: Identifier;
  status: 'PASS' | 'FAIL' | 'UNAVAILABLE';
  reason_codes?: Identifier[];
}

/** The risk service's finding set for one exact action, bound to subject and context. */
export interface AssessmentSubmission {
  assessment_id: Identifier;
  instruction_id: Identifier;
  action_revision: number;
  action_digest: Digest;
  route_id: Identifier;
  /** From the review view's policy.context_digest. */
  context_digest: Digest;
  profile_version: Identifier;
  mode: 'ENFORCE' | 'SHADOW';
  run_status: 'COMPLETE' | 'PARTIAL' | 'FAILED';
  observed_at: Timestamp;
  expires_at: Timestamp;
  /** One result per named check; a repeated name is refused. */
  checks: CheckResult[];
}

export interface AssessmentReceipt {
  assessment_id: Identifier;
  instruction_id: Identifier;
  action_revision: number;
  content_digest: Digest;
  recorded_at: Timestamp;
  /** False when the submission names another digest or context; stored, but it can never satisfy a policy. */
  subject_matches: boolean;
}

/** GET /v1/assessments/{assessment_id}: one recorded assessment, including a SHADOW one no decision consumes. */
export interface AssessmentView {
  assessment_id: Identifier;
  instruction_id: Identifier;
  action_revision: number;
  action_digest: Digest;
  route_id: Identifier;
  context_digest: Digest;
  profile_version: Identifier;
  mode: 'ENFORCE' | 'SHADOW';
  run_status: 'COMPLETE' | 'PARTIAL' | 'FAILED';
  observed_at: Timestamp;
  expires_at: Timestamp;
  recorded_at: Timestamp;
  /** One result per named check, ordered by name. */
  checks: CheckResult[];
  producer_id: Identifier;
}

export interface PolicyView {
  /** route_id@revision */
  policy_version: string;
  outcome: PolicyOutcome;
  reasons: string[];
  obligations: PolicyObligation[];
  missing_checks: Identifier[];
  assessment_id?: Identifier;
  context_digest: Digest;
  expires_at?: Timestamp;
  decision_id?: Identifier;
  /** Present for an entitled, separated approver when the decision carries a review obligation. */
  review_token?: string;
  /** Present on the review view when the latest assessment is a SHADOW one: readable with getAssessment, never applied to the decision. */
  shadow_assessment_id?: Identifier;
}

// ---- Module 1 §5C delegated grants ----

export interface GrantCreateRequest {
  /** Idempotency key per mandate. */
  request_id: Identifier;
  parent_grant_id?: Identifier;
  /** Required with parent_grant_id. */
  expected_parent_revision?: number;
  actor_ids: Identifier[];
  supplier_ids: Identifier[];
  delivery_ids: Identifier[];
  /** Per-operation ceiling in integer paise; at most the parent's effective ceiling. */
  ceiling_minor: number;
  valid_from?: Timestamp;
  valid_until: Timestamp;
}

export interface GrantView {
  grant_id: Identifier;
  mandate_id: Identifier;
  parent_grant_id?: Identifier;
  depth: number;
  revision: number;
  status: 'ACTIVE' | 'REVOKED';
  owner_id: Identifier;
  audience: Identifier;
  action_kinds: (typeof OPERATION)[];
  actor_ids: Identifier[];
  supplier_ids: Identifier[];
  delivery_ids: Identifier[];
  ceiling_minor: number;
  currency: Currency;
  valid_from: Timestamp;
  valid_until: Timestamp;
  scope_digest: Digest;
  created_at: Timestamp;
  revoked_at?: Timestamp;
}

/** The intersection from the mandate down to the grant. */
export interface EffectiveScope {
  actor_ids: Identifier[];
  supplier_ids: Identifier[];
  delivery_ids: Identifier[];
  ceiling_minor: number;
  valid_from: Timestamp;
  valid_until: Timestamp;
  live: boolean;
  reason?: string;
  chain_digest: Digest;
}

export interface GrantLineage {
  grant: GrantView;
  /** Root first. */
  lineage: GrantView[];
  effective: EffectiveScope;
  as_of: Timestamp;
}

export interface GrantRevokeResponse {
  grant_id: Identifier;
  status: 'REVOKED';
  revoked_at: Timestamp;
  revoked_grant_ids: Identifier[];
  released_minor: number;
  released_permit_ids: Identifier[];
  in_flight: Identifier[];
  buckets: Buckets;
}

// ---- Module 1 §5D typed resource pools ----

export type PoolKind = 'CAPACITY' | 'SLOTS' | 'WINDOW';

export interface PoolBinding {
  mandate_id: Identifier;
  /** Bind only the operations under this grant subtree; absent binds the whole mandate. */
  grant_id?: Identifier;
}

export interface PoolCreateRequest {
  pool_id: Identifier;
  kind: PoolKind;
  /** INR for CAPACITY, slot for SLOTS, count for WINDOW. */
  unit: string;
  capacity: number;
  /** WINDOW pools only. */
  window_seconds?: number;
  bindings: PoolBinding[];
}

export interface PoolView {
  pool_id: Identifier;
  kind: PoolKind;
  unit: string;
  capacity: number;
  revision: number;
  window_seconds?: number;
  status: 'ACTIVE' | 'FENCED';
  owner_id: Identifier;
  bindings: PoolBinding[];
  /** In the pool's unit; for WINDOW pools the admissions counted inside the window. */
  held: number;
  consumed: number;
  available: number;
  created_at: Timestamp;
  updated_at: Timestamp;
  as_of: Timestamp;
}

export interface PoolAdjustmentRequest {
  adjustment_id: Identifier;
  expected_revision: number;
  /** Signed; the new capacity is capacity + delta. */
  delta: number;
  reason: string;
  evidence_ref: string;
}

// ---- Module 1 §5E action-kind registry ----

export type ActionKindID = 'purchase_order.issue' | 'service.restart' | 'software.deploy' | 'code.merge' | 'file.deliver' | 'ai.allowance' | 'billing.credit' | 'credential.rotate';
export type Qualification = 'QUALIFIED' | 'OBSERVE_ONLY' | 'NOT_QUALIFIED';

export interface KindCapability {
  execute: boolean;
  lookup: boolean;
  fence: boolean;
  observe: boolean;
  readiness: boolean;
  proves_no_effect: boolean;
  auto_retry: boolean;
  dedupe_horizon: string;
  stable_identity: string;
}

export interface KindResources {
  monetary: boolean;
  unit?: string;
  pool_kinds: PoolKind[];
  consume_on: string;
  release_slot_on: string;
}

export interface ActionKind {
  id: ActionKindID;
  version: number;
  schema_id: string;
  digest_kind: string;
  material_fields: string[];
  source_identity: string;
  evidence_profile: string;
  capability: KindCapability;
  resources: KindResources;
  qualification: Qualification;
  /** Executable in this deployment. A kind in a request never adds a route. */
  enabled: boolean;
}

export interface ActionKinds {
  route_id: Identifier;
  adapter_id: Identifier;
  kinds: ActionKind[];
}

/** The engine's recovery reading of an unsettled operation. A reading, never a decision. */
export interface RecoveryView {
  state: 'IN_PROGRESS' | 'NO_EFFECT_PROVABLE' | 'OUTCOME_NOT_ESTABLISHED' | 'CONFLICT';
  /** QUEUED is provably never sent; NOT_RECORDED proves nothing either way. */
  send_marker: 'QUEUED' | 'SEND_STARTED' | 'NOT_RECORDED';
  route_proves_no_effect: boolean;
  destination_journal?: { create_attempt: boolean; create_done: boolean; blocked: boolean };
  missing: string[];
  next: string[];
}
/** State of the qualification gate for this deployment's route. */
export interface QualificationSubject {
  tenant_id: string;
  deployment_id: string;
  environment: 'SANDBOX' | 'CUSTOMER_STAGING' | 'PRODUCTION';
  route_id: string;
  destination_id: string;
  action_kind: string;
  lane: 'AUTONOMOUS' | 'HUMAN_APPROVED';
}
export interface QualificationHead { generation: number; payload_sha256: Digest }
export interface QualificationEnvelopeStatus {
  subject: QualificationSubject;
  head_published: boolean;
  wire_valid: boolean;
  generation?: number;
  payload_sha256?: Digest;
  published_by?: string;
  wire_error?: string;
  expires_at?: number;
  revocations: { known: boolean; payload_digests?: Digest[]; artifact_sha256?: Digest[]; key_ids?: string[] };
  observation: {
    present: boolean; subject: QualificationSubject; generation: number; sequence: number; observed_at: number; mandatory_failed?: boolean;
  };
  signal_delayed: boolean;
  witnessed_head?: QualificationHead;
}
export interface QualificationPublicationRequest { envelope_jws: CompactJWS; expected_generation: number }
export interface QualificationPublication extends QualificationHead { kid: string; claim_id: string; published_by: string }
export type QualificationRevocationKind = 'ENVELOPE' | 'ARTIFACT' | 'KEY';
export interface QualificationRevocationRequest { kind: QualificationRevocationKind; value: string; reason: string }
export interface QualificationRevocation { kind: QualificationRevocationKind; value: string; revoked_by: string }
export interface QualificationObservationRequest {
  generation: number; sequence: number; mandatory_failed?: boolean; signal_delayed?: boolean;
}
export interface QualificationObservation { accepted: boolean; generation: number; sequence: number; observed_at: number; source: string }
