// Package restart is the connector.Connector for the service.restart kind
// against a smrestartd staging destination (destinations/restart). It sends
// the authorised restart as its kind and canonical material and reports the
// destination's job facts; it never retries a write on its own and never
// treats a lost reply as "not sent".
//
// Two identities: the executor token (sm_create, sm_fence, sm_readiness,
// sm_lookup) and the observer token (sm_lookup, sm_observe, sm_list_since,
// the service and region revision reads). A read-only connector holds no
// executor token and refuses Execute, Fence and Readiness before anything is
// sent.
//
// D1 v1.2 failure rule: a transport failure, timeout or malformed reply is
// UNKNOWN for Execute and Fence, UNAVAILABLE for Lookup, NOT_READY for
// Readiness and an error for Observe and List.
package restart

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/actionkind"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
)

// Config configures a Connector.
type Config struct {
	// URL is the staging service's base URL (plain http only for a loopback host).
	URL           string
	ExecutorToken string
	ObserverToken string
	ReadOnly      bool
	Timeout       time.Duration
	Instance      string
	HTTPClient    *http.Client
}

// ErrReadOnly is returned by Execute, Fence and Readiness on a read-only
// connector. Nothing was sent.
var ErrReadOnly = errors.New("restart: read-only connector: no write is sent to the destination")

// Connector is safe for concurrent use.
type Connector struct {
	base     *url.URL
	exec     string
	obs      string
	readOnly bool
	timeout  time.Duration
	instance string
	client   *http.Client
}

var (
	_ connector.Connector      = (*Connector)(nil)
	_ connector.SupplierSource = (*Connector)(nil)
	_ connector.DeliverySource = (*Connector)(nil)
)

// New returns a Connector. It does not contact the destination.
func New(cfg Config) (*Connector, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("restart: URL must be an http(s) URL with a host")
	}
	if u.Scheme == "http" && !loopback(u.Hostname()) {
		return nil, errors.New("restart: plain http is allowed only for a loopback host; use https")
	}
	if cfg.ObserverToken == "" {
		return nil, errors.New("restart: ObserverToken is required")
	}
	if cfg.ReadOnly && cfg.ExecutorToken != "" {
		return nil, errors.New("restart: a read-only connector must not hold an executor token")
	}
	if !cfg.ReadOnly && (cfg.ExecutorToken == "" || cfg.ExecutorToken == cfg.ObserverToken) {
		return nil, errors.New("restart: ExecutorToken is required and must differ from ObserverToken")
	}
	c := &Connector{base: u, exec: cfg.ExecutorToken, obs: cfg.ObserverToken, readOnly: cfg.ReadOnly, timeout: cfg.Timeout, instance: cfg.Instance}
	if c.timeout <= 0 {
		c.timeout = 30 * time.Second
	}
	if c.instance == "" {
		c.instance = "restartd"
	}
	// A redirected POST can replay the write and its bearer credential at
	// another destination. Preserve the caller's transport without changing it.
	var client http.Client
	if cfg.HTTPClient != nil {
		client = *cfg.HTTPClient
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.client = &client
	return c, nil
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// call posts body to /v1/<method> with token and decodes the reply into out.
func (c *Connector) call(ctx context.Context, token, method string, body any, out any) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.ResolveReference(&url.URL{Path: "/v1/" + method}).String(), bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("transport: %w", err)
	}
	defer resp.Body.Close()
	const maxReply = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return fmt.Errorf("transport: %w", err)
	}
	if len(raw) > maxReply {
		return errors.New("destination reply exceeds limit")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("destination error: status %d", resp.StatusCode)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("malformed reply: %w", err)
	}
	return nil
}

type createReq struct {
	OpRef          string          `json:"op_ref"`
	PermitDigest   string          `json:"permit_digest"`
	ExpectedMinSeq int64           `json:"expected_min_seq"`
	CompanyRef     string          `json:"company_ref"`
	Kind           string          `json:"kind"`
	Material       json.RawMessage `json:"material"`
}

func (c *Connector) callResult(ctx context.Context, token, method, call, opRef string, body any, r *connector.Result) error {
	if err := c.call(ctx, token, method, body, r); err != nil {
		return err
	}
	if r.OpRef != opRef || r.Call != call || r.Outcome == "" {
		return errors.New("destination reply does not identify the requested operation and call")
	}
	if (r.CreateDone || r.Outcome == connector.Created || r.Outcome == connector.Exists || r.Outcome == connector.Found) && r.Destination == nil {
		return errors.New("destination reply lacks the reported job")
	}
	r.ConnectorReceivedAt = time.Now().UTC()
	if r.Source == "" {
		r.Source = c.instance
	}
	return nil
}

// Execute implements connector.Connector (sm_create).
func (c *Connector) Execute(ctx context.Context, a connector.Action) (connector.Result, error) {
	if c.readOnly {
		return connector.Result{}, ErrReadOnly
	}
	if a.Kind != actionkind.ServiceRestart {
		// The destination refuses other kinds too; this answer is given
		// before anything is sent and blocks nothing.
		return connector.Result{OpRef: a.OpRef, Call: "execute", Outcome: connector.Unknown, Reason: "KIND_OUT_OF_SCOPE"}, nil
	}
	var r connector.Result
	err := c.callResult(ctx, c.exec, "sm_create", "execute", a.OpRef, createReq{OpRef: a.OpRef, PermitDigest: a.PermitDigest, ExpectedMinSeq: a.ExpectedMinSeq, CompanyRef: a.CompanyRef, Kind: a.Kind, Material: a.Material}, &r)
	if err != nil {
		// Sent or possibly sent: never "not sent".
		return connector.Result{OpRef: a.OpRef, Call: "execute", Outcome: connector.Unknown, Reason: "REPLY_LOST", Source: c.instance}, nil
	}
	return r, nil
}

// Lookup implements connector.Connector (sm_lookup, observer identity).
func (c *Connector) Lookup(ctx context.Context, opRef string) (connector.Result, error) {
	var r connector.Result
	if err := c.callResult(ctx, c.obs, "sm_lookup", "lookup", opRef, map[string]any{"op_ref": opRef}, &r); err != nil {
		return connector.Result{OpRef: opRef, Call: "lookup", Outcome: connector.Unavailable, Reason: connector.ReasonDestinationUnavailable, Source: c.instance}, nil
	}
	return r, nil
}

// Fence implements connector.Connector (sm_fence).
func (c *Connector) Fence(ctx context.Context, opRef string, expectedMinSeq int64) (connector.Result, error) {
	if c.readOnly {
		return connector.Result{}, ErrReadOnly
	}
	var r connector.Result
	if err := c.callResult(ctx, c.exec, "sm_fence", "fence", opRef, map[string]any{"op_ref": opRef, "expected_min_seq": expectedMinSeq}, &r); err != nil {
		return connector.Result{OpRef: opRef, Call: "fence", Outcome: connector.Unknown, Reason: "REPLY_LOST", Source: c.instance}, nil
	}
	return r, nil
}

// Readiness implements connector.Connector (sm_readiness). Advisory only.
func (c *Connector) Readiness(ctx context.Context, a connector.Action) (connector.Result, error) {
	if c.readOnly {
		return connector.Result{}, ErrReadOnly
	}
	if a.Kind != actionkind.ServiceRestart {
		return connector.Result{OpRef: a.OpRef, Call: "readiness", Outcome: connector.NotReady, Reason: "KIND_OUT_OF_SCOPE"}, nil
	}
	var r connector.Result
	if err := c.callResult(ctx, c.exec, "sm_readiness", "readiness", a.OpRef, createReq{OpRef: a.OpRef, PermitDigest: a.PermitDigest, CompanyRef: a.CompanyRef, Kind: a.Kind, Material: a.Material}, &r); err != nil {
		return connector.Result{OpRef: a.OpRef, Call: "readiness", Outcome: connector.NotReady, Reason: connector.ReasonDestinationUnavailable, Source: c.instance}, nil
	}
	return r, nil
}

// Observe implements connector.Connector (sm_observe, observer identity).
func (c *Connector) Observe(ctx context.Context, a connector.Action) (connector.Result, error) {
	var r connector.Result
	if err := c.callResult(ctx, c.obs, "sm_observe", "observe", a.OpRef, createReq{OpRef: a.OpRef, PermitDigest: a.PermitDigest, CompanyRef: a.CompanyRef, Kind: a.Kind, Material: a.Material}, &r); err != nil {
		return connector.Result{}, err
	}
	return r, nil
}

// List implements connector.Connector (sm_list_since, observer identity).
func (c *Connector) List(ctx context.Context, checkpointSeq int64, limit int) (connector.ListPage, error) {
	var p connector.ListPage
	if err := c.call(ctx, c.obs, "sm_list_since", map[string]any{"checkpoint_seq": checkpointSeq, "limit": limit}, &p); err != nil {
		return connector.ListPage{}, err
	}
	return p, nil
}

// SupplierRevision implements connector.SupplierSource: the protected
// revision of the service definition (the restart's counterparty).
func (c *Connector) SupplierRevision(ctx context.Context, serviceRef string) (int64, error) {
	var out struct {
		Revision int64  `json:"revision"`
		Status   string `json:"status"`
		Found    bool   `json:"found"`
	}
	if err := c.call(ctx, c.obs, "sm_service", map[string]any{"service": serviceRef}, &out); err != nil {
		return 0, err
	}
	if !out.Found {
		return 0, fmt.Errorf("restart: service %q: %s", serviceRef, connector.ReasonMappingMissing)
	}
	return out.Revision, nil
}

// DeliveryRevision implements connector.DeliverySource: the protected
// revision of the region definition (the restart's location). The region
// is named as "service/region" by the engine's location mapping, or as a
// bare region when the service is unambiguous.
func (c *Connector) DeliveryRevision(ctx context.Context, regionRef string) (int64, error) {
	service, region := splitRegion(regionRef)
	var out struct {
		Revision int64 `json:"revision"`
		Found    bool  `json:"found"`
	}
	if err := c.call(ctx, c.obs, "sm_region", map[string]any{"service": service, "region": region}, &out); err != nil {
		return 0, err
	}
	if !out.Found {
		return 0, fmt.Errorf("restart: region %q: %s", regionRef, connector.ReasonMappingMissing)
	}
	return out.Revision, nil
}

// splitRegion reads "service/region"; a bare region has an empty service
// and the destination resolves it when exactly one service has it.
func splitRegion(ref string) (service, region string) {
	for i := 0; i < len(ref); i++ {
		if ref[i] == '/' {
			return ref[:i], ref[i+1:]
		}
	}
	return "", ref
}
