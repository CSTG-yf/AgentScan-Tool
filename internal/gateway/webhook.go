// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/redaction"
	"github.com/defenseclaw/defenseclaw/internal/telemetry"
	"github.com/google/uuid"
)

// WebhookDispatcher sends structured JSON payloads to configured webhook
// endpoints when enforcement events occur. Modeled after the SplunkForwarder.
type WebhookDispatcher struct {
	endpoints []webhookEndpoint

	// connectorEndpoints holds per-connector webhook endpoints (D5b). An
	// event whose Connector has an override (see connectorOverride) is
	// dispatched only to these, never to the global endpoints above; events
	// for connectors absent here inherit the global endpoints. Keyed by
	// normalized connector name.
	connectorEndpoints map[string][]webhookEndpoint

	// connectorOverride records connectors with an explicit per-connector
	// webhooks dimension (a present list, possibly empty). A connector
	// present here with no connectorEndpoints SUPPRESSES global dispatch for
	// its events (the tri-state's empty-list case); a connector absent here
	// INHERITS the global endpoints (the safety default — no silent drop).
	connectorOverride map[string]bool

	client       *http.Client
	retryBackoff time.Duration
	sem          chan struct{} // bounded concurrency
	logger       *log.Logger
	debug        bool
	wg           sync.WaitGroup
	done         chan struct{}
	otel         atomic.Pointer[telemetry.Provider]
	lifecycleMu  sync.Mutex
	closed       bool
}

type webhookEndpoint struct {
	url         string
	channelType string // slack, pagerduty, webex, feishu, generic
	secret      string
	roomID      string
	timeout     time.Duration
	minSeverity int
	events      map[string]bool
	cooldown    time.Duration
	mu          sync.Mutex
	lastSent    map[string]time.Time // key: "target\x00action"

	// Circuit breaker (per-endpoint): 5 consecutive delivery failures → open 60s.
	brkMu               sync.Mutex
	consecutiveFailures int
	circuitOpenUntil    time.Time
	breakerTripped      bool // latched until a successful delivery emits circuit-closed
}

const (
	webhookMaxRetries      = 3
	webhookRetryBackoff    = 2 * time.Second
	webhookMaxConcurrency  = 20
	webhookDefaultTimeout  = 10 * time.Second
	webhookDefaultCooldown = 300 * time.Second // 5 minutes

)

// Tuned for production; tests may override (see webhook_test.go init).
var (
	webhookCircuitFailureThreshold = 5
	webhookCircuitOpenDuration     = 60 * time.Second
)

// NewWebhookDispatcher creates a dispatcher from the global webhook config
// slice. Endpoints with enabled=false, empty URL, or unsafe URLs are skipped.
//
// The optional obs argument carries the per-connector observability routing
// overrides (D5b): for each connector whose webhooks dimension is set, its
// endpoints are built so that connector's events dispatch only to them
// (override), and an explicit empty list suppresses the global endpoints for
// that connector. A connector with no override inherits the global endpoints.
// obs is variadic so existing call sites that route everything globally keep
// compiling; pass cfg.Observability to activate per-connector routing.
//
// Returns nil only when there are no global endpoints AND no per-connector
// endpoints — a global-empty install that routes a connector to its own
// webhook still yields a live dispatcher.
func NewWebhookDispatcher(cfgs []config.WebhookConfig, obs ...config.ObservabilityConfig) *WebhookDispatcher {
	logger := log.New(os.Stderr, "[webhook] ", 0)
	endpoints := buildWebhookEndpoints(cfgs, logger)

	var connectorEndpoints map[string][]webhookEndpoint
	var connectorOverride map[string]bool
	connEndpointCount := 0
	if len(obs) > 0 {
		o := obs[0]
		for _, name := range o.ConnectorNames() {
			if !o.HasConnectorWebhooksOverride(name) {
				continue // webhooks dimension unset → inherit global.
			}
			key := normalizeWebhookConnector(name)
			if key == "" {
				continue
			}
			if connectorOverride == nil {
				connectorOverride = make(map[string]bool)
				connectorEndpoints = make(map[string][]webhookEndpoint)
			}
			// Mark the override first so the empty-list suppress case holds
			// even when the override builds zero endpoints.
			connectorOverride[key] = true
			eps := buildWebhookEndpoints(o.EffectiveWebhooks(name, nil), logger)
			if len(eps) > 0 {
				connectorEndpoints[key] = eps
				connEndpointCount += len(eps)
			}
		}
	}

	if len(endpoints) == 0 && connEndpointCount == 0 {
		return nil
	}
	allowLoopback := os.Getenv("DEFENSECLAW_WEBHOOK_ALLOW_LOCALHOST") == "1"
	return &WebhookDispatcher{
		endpoints:          endpoints,
		connectorEndpoints: connectorEndpoints,
		connectorOverride:  connectorOverride,
		client:             newWebhookHTTPClient(allowLoopback, logger),
		retryBackoff:       webhookRetryBackoff,
		sem:                make(chan struct{}, webhookMaxConcurrency),
		logger:             logger,
		debug:              os.Getenv("DEFENSECLAW_WEBHOOK_DEBUG") == "1",
		done:               make(chan struct{}),
	}
}

// buildWebhookEndpoints translates a webhook config slice into the runtime
// endpoint structs, skipping disabled / empty-URL / SSRF-unsafe entries.
// Shared by the global and per-connector (D5b) construction paths so both
// apply identical validation, cooldown, and severity handling.
func buildWebhookEndpoints(cfgs []config.WebhookConfig, logger *log.Logger) []webhookEndpoint {
	var endpoints []webhookEndpoint
	for _, c := range cfgs {
		if !c.Enabled || c.URL == "" {
			continue
		}
		if err := validateWebhookURL(c.URL); err != nil {
			logger.Printf("rejected endpoint %s: %v", c.URL, err)
			continue
		}
		evts := make(map[string]bool)
		for _, e := range c.Events {
			evts[strings.ToLower(e)] = true
		}
		timeout := time.Duration(c.TimeoutSeconds) * time.Second
		if timeout <= 0 {
			timeout = webhookDefaultTimeout
		}
		var cooldown time.Duration
		switch {
		case c.CooldownSeconds == nil:
			cooldown = webhookDefaultCooldown
		case *c.CooldownSeconds <= 0:
			cooldown = 0
		default:
			cooldown = time.Duration(*c.CooldownSeconds) * time.Second
		}
		endpoints = append(endpoints, webhookEndpoint{
			url:         c.URL,
			channelType: strings.ToLower(c.Type),
			secret:      c.ResolvedSecret(),
			roomID:      c.RoomID,
			minSeverity: audit.SeverityRank(c.MinSeverity),
			events:      evts,
			timeout:     timeout,
			cooldown:    cooldown,
			lastSent:    make(map[string]time.Time),
		})
	}
	return endpoints
}

// normalizeWebhookConnector canonicalizes a connector name for per-connector
// webhook routing (trim + lowercase + hyphen/underscore alias fold). Mirrors
// config.normalizeConnectorKey and sinks.normalizeConnector — kept local so
// the routing key matches whether the operator wrote the canonical name or an
// alias under observability.connectors.
func normalizeWebhookConnector(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "open-hands", "open_hands":
		return "openhands"
	default:
		return n
	}
}

// endpointsForConnector returns the endpoint slice an event with the given
// connector dispatches to, honoring the per-connector tri-state: the global
// endpoints when the connector has no override (inherit), or the connector's
// own endpoints (possibly empty = suppress) when it does. The returned slice
// shares its backing array with the dispatcher's stored endpoints — callers
// index it by pointer (&eps[i]) exactly like the global path, never copy it.
func (d *WebhookDispatcher) endpointsForConnector(connector string) []webhookEndpoint {
	if connector != "" && len(d.connectorOverride) > 0 {
		key := normalizeWebhookConnector(connector)
		if d.connectorOverride[key] {
			return d.connectorEndpoints[key]
		}
	}
	return d.endpoints
}

// newWebhookHTTPClient builds the http.Client used to deliver webhooks. It
// installs:
//
//   - secureDialContext: every TCP dial re-resolves the destination and
//     rejects private/loopback/link-local/cloud-metadata addresses. This
//     defeats the F-1306 DNS-rebinding window where validateWebhookURL
//     saw a public IP at config time but Go's default dialer later
//     resolved a private IP.
//
//   - CheckRedirect: every redirect target is re-validated through
//     validateWebhookURL. Pre-fix, an attacker-controlled webhook
//     endpoint could 302 the dispatcher to http://127.0.0.1:6379/
//     (Redis) or http://169.254.169.254/ (cloud IMDS) and have Go's
//     default redirect policy follow it.
//
// allowLoopback is wired from DEFENSECLAW_WEBHOOK_ALLOW_LOCALHOST=1 so dev
// workflows that intentionally point at 127.0.0.1 still work.
func newWebhookHTTPClient(allowLoopback bool, logger *log.Logger) *http.Client {
	transport := &http.Transport{
		DialContext:           secureDialContext(allowLoopback, 10*time.Second),
		MaxIdleConns:          10,
		MaxIdleConnsPerHost:   5,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Conservative cap (Go's default is 10) and cheap.
			if len(via) >= 5 {
				return fmt.Errorf("webhook: redirect chain length %d exceeded", len(via))
			}
			if err := validateWebhookURL(req.URL.String()); err != nil {
				if logger != nil {
					logger.Printf("rejected redirect to %s: %v",
						req.URL.Redacted(), err)
				}
				return fmt.Errorf("webhook redirect rejected: %w", err)
			}
			return nil
		},
	}
}

// BindObservability attaches the OTel provider for webhook latency,
// cooldown, and circuit-breaker metrics. Safe to call with nil.
func (d *WebhookDispatcher) BindObservability(p *telemetry.Provider) {
	if d == nil {
		return
	}
	d.otel.Store(p)
}

func hashWebhookTargetURL(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:12])
}

func emitWebhookCircuitActivity(targetHash, transition string) {
	// Circuit-breaker transitions fire from the dispatch goroutine,
	// detached from any request context. Writer.Emit stamps the
	// sidecar id via gatewaylog.SidecarInstanceID(); other
	// correlation fields stay empty, which is semantically correct
	// — a dispatch failure isn't bound to a specific caller.
	emitEvent(context.Background(), gatewaylog.Event{
		EventType: gatewaylog.EventActivity,
		Severity:  gatewaylog.SeverityInfo,
		Activity: &gatewaylog.ActivityPayload{
			Actor:      "defenseclaw-webhook",
			Action:     transition,
			TargetType: "webhook_endpoint",
			TargetID:   targetHash,
		},
	})
}

// Dispatch sends the event to all matching endpoints asynchronously.
// Events dispatched after Close are silently dropped.
//
// The Details field is redacted here as a last-mile belt-and-braces
// guarantee: while audit.Logger.forwardToSinks already redacts,
// several callers (proxy.sendEnforcementAlert, sidecar health alerts,
// watchdog recovery alerts) build events directly and call Dispatch
// without going through audit.Logger. Redacting at the webhook
// boundary makes the PII-safety property hold regardless of the
// caller's discipline. ForSinkReason is idempotent so the double-
// redaction case is a no-op.
func (d *WebhookDispatcher) Dispatch(event audit.Event) {
	if d == nil || d.closing() {
		return
	}
	event.Details = redaction.ForSinkReason(event.Details)
	if event.ID == "" {
		event.ID = uuid.New().String()
	}
	rank := audit.SeverityRank(event.Severity)
	action := strings.ToLower(event.Action)
	eventCategory := categorizeAction(action)

	// Per-connector routing (D5b): an event whose connector has an explicit
	// webhooks override fires only at that connector's endpoints (empty =
	// suppress); every other event inherits the global endpoints. Keys off
	// event.Connector, stamped by the proxy guardrail path / connector glue.
	endpoints := d.endpointsForConnector(event.Connector)
	for i := range endpoints {
		ep := &endpoints[i]
		if rank < ep.minSeverity {
			continue
		}
		if len(ep.events) > 0 && !ep.events[eventCategory] {
			continue
		}
		cooldownKey := event.Target + "\x00" + action
		if !ep.claimSlot(cooldownKey) {
			d.logger.Printf("suppressed duplicate %s/%s for %s (cooldown %s)",
				event.Target, action, ep.url, ep.cooldown)
			ctx := context.Background()
			tHash := hashWebhookTargetURL(ep.url)
			if tel := d.otel.Load(); tel != nil {
				tel.RecordWebhookCooldownSuppressed(ctx, ep.channelType)
				tel.RecordWebhookDispatch(ctx, ep.channelType, "cooldown_suppressed", 0)
				tel.RecordWebhookLatency(ctx, ep.channelType, tHash, 0, 0)
			}
			emitError(ctx, string(gatewaylog.SubsystemWebhook), string(gatewaylog.ErrCodeWebhookCooldown),
				"webhook delivery suppressed: duplicate target/action within cooldown window", nil)
			continue
		}
		if !d.startDelivery() {
			return
		}
		go func(ep *webhookEndpoint, key string) {
			defer d.wg.Done()
			d.sem <- struct{}{}
			defer func() { <-d.sem }()
			if d.send(ep, event) {
				ep.confirmSent(key)
			} else {
				ep.releaseSlot(key)
			}
		}(ep, cooldownKey)
	}
}

// Close drains all in-flight sends (including retries) and then returns.
// New dispatches after Close are silently dropped.
func (d *WebhookDispatcher) Close() {
	if d == nil {
		return
	}
	d.lifecycleMu.Lock()
	if !d.closed {
		d.closed = true
		close(d.done)
	}
	d.lifecycleMu.Unlock()
	d.wg.Wait()
}

// closing returns true after Close has been called.
func (d *WebhookDispatcher) closing() bool {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	return d.closed
}

// startDelivery serializes WaitGroup.Add with Close's transition to closed.
// sync.WaitGroup does not permit an Add racing a Wait when the counter can be
// zero; the lifecycle mutex guarantees Close observes every accepted delivery
// before it begins waiting and that no later delivery can increment the group.
func (d *WebhookDispatcher) startDelivery() bool {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	if d.closed {
		return false
	}
	d.wg.Add(1)
	return true
}

// claimSlot atomically checks the cooldown and reserves the slot so
// concurrent dispatches for the same key are suppressed. Returns false
// if the key is already within its cooldown window.
func (ep *webhookEndpoint) claimSlot(key string) bool {
	if ep.cooldown <= 0 {
		return true
	}
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if last, ok := ep.lastSent[key]; ok && time.Since(last) < ep.cooldown {
		return false
	}
	ep.lastSent[key] = time.Now()
	return true
}

// confirmSent refreshes the cooldown timestamp to the actual delivery
// time and lazily prunes stale entries.
func (ep *webhookEndpoint) confirmSent(key string) {
	if ep.cooldown <= 0 {
		return
	}
	now := time.Now()
	ep.mu.Lock()
	defer ep.mu.Unlock()
	ep.lastSent[key] = now
	if len(ep.lastSent) > 64 {
		pruneThreshold := 2 * ep.cooldown
		for k, ts := range ep.lastSent {
			if now.Sub(ts) > pruneThreshold {
				delete(ep.lastSent, k)
			}
		}
	}
}

// releaseSlot removes the cooldown claim when delivery fails, allowing
// future dispatch attempts for the same key.
func (ep *webhookEndpoint) releaseSlot(key string) {
	if ep.cooldown <= 0 {
		return
	}
	ep.mu.Lock()
	defer ep.mu.Unlock()
	delete(ep.lastSent, key)
}

func (ep *webhookEndpoint) refreshCircuitAfterCooldown() {
	ep.brkMu.Lock()
	defer ep.brkMu.Unlock()
	if !ep.circuitOpenUntil.IsZero() && !time.Now().Before(ep.circuitOpenUntil) {
		ep.circuitOpenUntil = time.Time{}
	}
}

func (ep *webhookEndpoint) circuitBlocksNow() bool {
	ep.brkMu.Lock()
	defer ep.brkMu.Unlock()
	return !ep.circuitOpenUntil.IsZero() && time.Now().Before(ep.circuitOpenUntil)
}

func (ep *webhookEndpoint) noteWebhookFailure(d *WebhookDispatcher, targetHash string) {
	ep.brkMu.Lock()
	ep.consecutiveFailures++
	opened := false
	if ep.consecutiveFailures >= webhookCircuitFailureThreshold {
		ep.consecutiveFailures = 0
		ep.circuitOpenUntil = time.Now().Add(webhookCircuitOpenDuration)
		ep.breakerTripped = true
		opened = true
	}
	ep.brkMu.Unlock()
	if tel := d.otel.Load(); opened && tel != nil {
		ctx := context.Background()
		tel.RecordWebhookCircuitBreaker(ctx, targetHash, "opened")
		emitWebhookCircuitActivity(targetHash, "webhook-circuit-open")
	}
}

func (ep *webhookEndpoint) noteWebhookSuccess(d *WebhookDispatcher, targetHash string) {
	ep.brkMu.Lock()
	shouldClose := ep.breakerTripped
	ep.consecutiveFailures = 0
	ep.circuitOpenUntil = time.Time{}
	ep.breakerTripped = false
	ep.brkMu.Unlock()
	if tel := d.otel.Load(); shouldClose && tel != nil {
		ctx := context.Background()
		tel.RecordWebhookCircuitBreaker(ctx, targetHash, "closed")
		emitWebhookCircuitActivity(targetHash, "webhook-circuit-closed")
	}
}

func (d *WebhookDispatcher) send(ep *webhookEndpoint, event audit.Event) bool {
	tctx := context.Background()
	targetHash := hashWebhookTargetURL(ep.url)
	record := func(status int, ms float64, outcome string) {
		tel := d.otel.Load()
		if tel == nil {
			return
		}
		tel.RecordWebhookLatency(tctx, ep.channelType, targetHash, status, ms)
		tel.RecordWebhookDispatch(tctx, ep.channelType, outcome, ms)
	}

	ep.refreshCircuitAfterCooldown()
	if ep.circuitBlocksNow() {
		record(0, 0, "circuit_open")
		return false
	}

	var payload []byte
	var err error

	payload, err = buildWebhookPayload(ep, event)
	if err != nil {
		d.logger.Printf("format error for %s: %v", ep.url, err)
		record(0, 0, "failed")
		ep.noteWebhookFailure(d, targetHash)
		return false
	}

	start := time.Now()
	var lastStatus int

	for attempt := 0; attempt <= webhookMaxRetries; attempt++ {
		if attempt > 0 {
			backoff := d.retryBackoff * time.Duration(attempt)
			time.Sleep(backoff)
		}

		ctx, cancel := context.WithTimeout(context.Background(), ep.timeout)
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, ep.url, bytes.NewReader(payload))
		if reqErr != nil {
			cancel()
			d.logger.Printf("request error for %s: %v", ep.url, reqErr)
			lastStatus = 0
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		d.setAuthHeaders(req, ep, payload)

		resp, doErr := d.client.Do(req)
		if doErr != nil {
			cancel()
			d.logger.Printf("send to %s attempt %d/%d failed: %v",
				ep.url, attempt+1, webhookMaxRetries+1, doErr)
			lastStatus = 0
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
		cancel()
		lastStatus = resp.StatusCode

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			// A 2xx is not proof of delivery: Feishu/Lark custom bots answer
			// HTTP 200 with {"code":<non-zero>} when they reject the message
			// (bad signature 19021, IP not allowed 19022, keyword missing
			// 19024). Without this check every rejected alert would look
			// delivered and be silently dropped.
			if ok, retryable, detail := channelResponseResult(ep.channelType, body); !ok {
				d.logger.Printf("%s accepted HTTP %d but rejected the payload (%s, retryable=%v)",
					ep.url, resp.StatusCode, detail, retryable)
				if retryable && attempt < webhookMaxRetries {
					continue
				}
				ms := time.Since(start).Milliseconds()
				record(resp.StatusCode, float64(ms), "failed")
				ep.noteWebhookFailure(d, targetHash)
				return false
			}
			ms := time.Since(start).Milliseconds()
			// Delivered alerts are logged unconditionally: "the alert I saw in
			// the chat, when did it leave the gateway" is the first question
			// during an incident, and the log is the only place that answers it.
			d.logger.Printf("delivered to %s (status=%d action=%s severity=%s latency=%dms)",
				ep.url, resp.StatusCode, event.Action, event.Severity, ms)
			record(resp.StatusCode, float64(ms), "delivered")
			ep.noteWebhookSuccess(d, targetHash)
			return true
		}

		if !isRetryable(resp.StatusCode) {
			d.logger.Printf("%s returned %d (permanent failure), not retrying",
				ep.url, resp.StatusCode)
			ms := time.Since(start).Milliseconds()
			record(lastStatus, float64(ms), "failed")
			ep.noteWebhookFailure(d, targetHash)
			return false
		}

		if resp.StatusCode == 429 {
			if ra := resp.Header.Get("Retry-After"); ra != "" {
				if secs, parseErr := strconv.Atoi(ra); parseErr == nil && secs > 0 && secs <= 120 {
					time.Sleep(time.Duration(secs) * time.Second)
					continue
				}
			}
		}

		d.logger.Printf("%s returned %d, attempt %d/%d",
			ep.url, resp.StatusCode, attempt+1, webhookMaxRetries+1)
	}
	d.logger.Printf("exhausted retries for %s", ep.url)
	ms := time.Since(start).Milliseconds()
	record(lastStatus, float64(ms), "failed")
	ep.noteWebhookFailure(d, targetHash)
	return false
}

// setAuthHeaders applies authentication and payload signing per channel type.
func (d *WebhookDispatcher) setAuthHeaders(req *http.Request, ep *webhookEndpoint, payload []byte) {
	if ep.secret == "" {
		return
	}
	switch ep.channelType {
	case "webex":
		req.Header.Set("Authorization", "Bearer "+ep.secret)
	case "generic":
		sig := computeHMAC(payload, ep.secret)
		req.Header.Set("X-Hub-Signature-256", "sha256="+sig)
	case "pagerduty":
		// routing_key is in the payload body, no header needed
	}
}

// computeHMAC returns the hex-encoded HMAC-SHA256 of data using the given key.
func computeHMAC(data []byte, key string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

// isRetryable returns true for status codes that may succeed on retry.
func isRetryable(status int) bool {
	return status == 429 || (status >= 500 && status < 600)
}

// ---------------------------------------------------------------------------
// URL validation (SSRF prevention)
// ---------------------------------------------------------------------------

var lookupWebhookIPs = net.LookupIP

// validateWebhookURL ensures the URL is safe for outbound webhook delivery.
// Blocks non-HTTP schemes, localhost, private/link-local IP ranges, and
// cloud metadata endpoints.
func validateWebhookURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return fmt.Errorf("scheme %q not allowed (must be http or https)", scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("empty hostname")
	}
	allowLocal := os.Getenv("DEFENSECLAW_WEBHOOK_ALLOW_LOCALHOST") == "1"

	hostLower := strings.ToLower(host)
	if hostLower == "localhost" {
		if !allowLocal {
			return fmt.Errorf("localhost not allowed (set DEFENSECLAW_WEBHOOK_ALLOW_LOCALHOST=1 for local dev)")
		}
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		ips, resolveErr := lookupWebhookIPs(host)
		if resolveErr != nil {
			return nil // allow DNS names that can't be resolved at config time
		}
		for _, resolved := range ips {
			if isPrivateIP(resolved) {
				if allowLocal && resolved.IsLoopback() {
					continue
				}
				return fmt.Errorf("hostname %q resolves to private IP %s", host, resolved)
			}
		}
		return nil
	}
	if isPrivateIP(ip) {
		if allowLocal && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("IP %s is private/reserved", ip)
	}
	return nil
}

func isPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	// F-1225 (parity): collapse IPv4-mapped IPv6 ("::ffff:127.0.0.1") to
	// its canonical IPv4 form so the IPv4 private-range checks below
	// catch it. Without this, an attacker can use the v6-mapped form to
	// route around the IPv4 ranges via dial syntax like
	// http://[::ffff:127.0.0.1]/.
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	// Use the standard library's classification helpers first — they
	// reflect the kernel's view of "address class" and are kept current
	// with new RFCs. The explicit CIDR list below is belt-and-suspenders
	// in case future Go versions lag.
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || ip.IsPrivate() {
		return true
	}
	privateRanges := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16", // link-local / cloud metadata
		"::1/128",
		"fc00::/7",
		"fe80::/10",
	}
	for _, cidr := range privateRanges {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Payload formatters
// ---------------------------------------------------------------------------

func formatSlackPayload(event audit.Event) ([]byte, error) {
	color := slackColor(event.Severity)
	title := fmt.Sprintf("DefenseClaw: %s", event.Action)
	fields := []map[string]interface{}{
		{"type": "mrkdwn", "text": fmt.Sprintf("*Severity:* %s", event.Severity)},
		{"type": "mrkdwn", "text": fmt.Sprintf("*Target:* %s", event.Target)},
	}
	if event.Connector != "" {
		fields = append(fields, map[string]interface{}{
			"type": "mrkdwn", "text": fmt.Sprintf("*Connector:* %s", event.Connector),
		})
	}
	if event.Details != "" {
		details := event.Details
		if len(details) > 500 {
			details = details[:500] + "..."
		}
		fields = append(fields, map[string]interface{}{
			"type": "mrkdwn", "text": fmt.Sprintf("*Details:* %s", details),
		})
	}

	payload := map[string]interface{}{
		"attachments": []map[string]interface{}{
			{
				"color": color,
				"blocks": []map[string]interface{}{
					{
						"type": "header",
						"text": map[string]string{"type": "plain_text", "text": title},
					},
					{
						"type":   "section",
						"fields": fields,
					},
					{
						"type": "context",
						"elements": []map[string]string{
							{"type": "mrkdwn", "text": fmt.Sprintf("_Event ID: %s | %s_", event.ID, event.Timestamp.Format(time.RFC3339))},
						},
					},
				},
			},
		},
	}
	return json.Marshal(payload)
}

func formatPagerDutyPayload(event audit.Event, routingKey string) ([]byte, error) {
	pdSeverity := "info"
	switch strings.ToUpper(event.Severity) {
	case "CRITICAL":
		pdSeverity = "critical"
	case "HIGH":
		pdSeverity = "error"
	case "MEDIUM":
		pdSeverity = "warning"
	}

	payload := map[string]interface{}{
		"routing_key":  routingKey,
		"event_action": "trigger",
		"dedup_key":    fmt.Sprintf("defenseclaw-%s-%s", event.Target, event.Action),
		"payload": map[string]interface{}{
			"summary":   fmt.Sprintf("DefenseClaw %s: %s on %s", event.Action, event.Severity, event.Target),
			"source":    "defenseclaw",
			"severity":  pdSeverity,
			"timestamp": event.Timestamp.Format(time.RFC3339),
			"custom_details": map[string]string{
				"action":    event.Action,
				"target":    event.Target,
				"severity":  event.Severity,
				"details":   event.Details,
				"event_id":  event.ID,
				"connector": event.Connector,
			},
		},
	}
	return json.Marshal(payload)
}

func formatWebexPayload(event audit.Event, roomID string) ([]byte, error) {
	severity := strings.ToUpper(event.Severity)
	icon := webexSeverityIcon(severity)
	markdown := fmt.Sprintf(
		"%s **DefenseClaw: %s**\n\n"+
			"- **Severity:** %s\n"+
			"- **Target:** `%s`\n"+
			"- **Actor:** %s\n",
		icon, event.Action, severity, event.Target, event.Actor,
	)
	if event.Connector != "" {
		markdown += fmt.Sprintf("- **Connector:** %s\n", event.Connector)
	}
	if event.Details != "" {
		details := event.Details
		if len(details) > 500 {
			details = details[:500] + "..."
		}
		markdown += fmt.Sprintf("- **Details:** %s\n", details)
	}
	markdown += fmt.Sprintf("\n_Event ID: %s | %s_", event.ID, event.Timestamp.Format(time.RFC3339))

	payload := map[string]interface{}{
		"markdown": markdown,
	}
	if roomID != "" {
		payload["roomId"] = roomID
	}
	return json.Marshal(payload)
}

func formatGenericPayload(event audit.Event) ([]byte, error) {
	eventData := map[string]interface{}{
		"id":        event.ID,
		"timestamp": event.Timestamp.Format(time.RFC3339),
		"action":    event.Action,
		"target":    event.Target,
		"actor":     event.Actor,
		"details":   event.Details,
		"severity":  event.Severity,
		"run_id":    event.RunID,
		"trace_id":  event.TraceID,
	}
	// Attribute the alert to the originating connector so operators can
	// route/triage per connector in a multi-connector install. Omitted
	// when unknown to keep single-connector payloads unchanged.
	if event.Connector != "" {
		eventData["connector"] = event.Connector
	}
	if strings.Contains(strings.ToLower(event.Action), "block") {
		eventData["defenseclaw_blocked"] = true
		eventData["defenseclaw_reason"] = event.Details
	}
	payload := map[string]interface{}{
		"webhook_type":        "defenseclaw_enforcement",
		"defenseclaw_version": "1.0",
		"event":               eventData,
	}
	return json.Marshal(payload)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func slackColor(severity string) string {
	switch strings.ToUpper(severity) {
	case "CRITICAL":
		return "#FF0000"
	case "HIGH":
		return "#FF6600"
	case "MEDIUM":
		return "#FFCC00"
	case "LOW":
		return "#36A64F"
	default:
		return "#439FE0"
	}
}

func webexSeverityIcon(severity string) string {
	switch severity {
	case "CRITICAL":
		return "🔴"
	case "HIGH":
		return "🟠"
	case "MEDIUM":
		return "🟡"
	case "LOW":
		return "🟢"
	default:
		return "🔵"
	}
}

func categorizeAction(action string) string {
	switch {
	case strings.Contains(action, "gateway-down"),
		strings.Contains(action, "gateway-recovered"),
		strings.Contains(action, "guardrail-degraded"):
		return "health"
	case strings.Contains(action, "guardrail"):
		return "guardrail"
	case strings.Contains(action, "drift"),
		strings.Contains(action, "rescan"):
		return "drift"
	case strings.Contains(action, "hook"):
		return "hook"
	case strings.Contains(action, "block"),
		strings.Contains(action, "quarantine"),
		strings.Contains(action, "disable"):
		return "block"
	case strings.Contains(action, "scan"):
		return "scan"
	default:
		return action
	}
}

// ---------------------------------------------------------------------------
// Feishu / Lark custom bot (type: feishu)
// ---------------------------------------------------------------------------
//
// A Feishu group "custom bot" is addressed by a webhook URL that already
// carries the bot token; there is no login, OAuth, or app registration. The
// only credential is an optional signing secret, and the signature travels in
// the JSON body (not a header), so setAuthHeaders must leave Feishu alone.
//
// Two quirks drive this implementation:
//   - The signature is base64(HMAC-SHA256(key = timestamp+"\n"+secret,
//     msg = "")) with a second-resolution timestamp that must be within one
//     hour of Feishu's clock.
//   - Rejections still come back as HTTP 200 with a non-zero `code`, so
//     callers must inspect the body (see channelResponseResult).

const (
	// feishuCodeRateLimited is the custom-bot frequency-control code. It is the
	// only Feishu rejection worth retrying; the rest (19001/19002/19021/19022/
	// 19024) are configuration errors that will fail identically forever.
	feishuCodeRateLimited = 11232
	// feishuCardDetailsLimit bounds the detail block so a huge redacted reason
	// cannot make Feishu drop the whole card.
	feishuCardDetailsLimit = 600
)

// buildWebhookPayload renders the channel-specific request body. Shared by the
// dispatcher and the settings-API connectivity test so "test passes" implies
// "a real event will also arrive".
func buildWebhookPayload(ep *webhookEndpoint, event audit.Event) ([]byte, error) {
	switch ep.channelType {
	case "slack":
		return formatSlackPayload(event)
	case "pagerduty":
		return formatPagerDutyPayload(event, ep.secret)
	case "webex":
		return formatWebexPayload(event, ep.roomID)
	case "feishu":
		return formatFeishuPayload(event, ep.secret, time.Now().Unix())
	default:
		return formatGenericPayload(event)
	}
}

// feishuBodyCode extracts the business result code from a Feishu/Lark custom
// bot response body. found is false when the body carries no recognisable
// result (non-JSON, or a shape we do not know), in which case callers should
// trust the HTTP status rather than invent a failure.
func feishuBodyCode(body []byte) (code int, msg string, found bool) {
	var resp struct {
		Code          *int   `json:"code"`
		Msg           string `json:"msg"`
		StatusCode    *int   `json:"StatusCode"`
		StatusMessage string `json:"StatusMessage"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return 0, "", false
	}
	switch {
	case resp.Code != nil:
		return *resp.Code, resp.Msg, true
	case resp.StatusCode != nil:
		return *resp.StatusCode, resp.StatusMessage, true
	default:
		return 0, "", false
	}
}

// channelResponseResult reports whether a 2xx response actually represents a
// delivered message for channels that can reject a request while still
// answering 200. Channels without this quirk always succeed on 2xx.
func channelResponseResult(channelType string, body []byte) (ok, retryable bool, detail string) {
	if channelType != "feishu" {
		return true, false, ""
	}
	code, msg, found := feishuBodyCode(body)
	if !found {
		// Non-JSON body (a proxy interstitial, a captive portal). Do not
		// invent a failure we cannot prove; the HTTP status stands.
		return true, false, ""
	}
	if code == 0 {
		return true, false, ""
	}
	return false, code == feishuCodeRateLimited, fmt.Sprintf("code=%d msg=%s", code, truncateForCard(msg, 200))
}

// feishuSign computes the custom-bot signature:
// base64(HMAC-SHA256(key = "<ts>\n<secret>", msg = "")).
func feishuSign(secret string, ts int64) string {
	mac := hmac.New(sha256.New, []byte(strconv.FormatInt(ts, 10)+"\n"+secret))
	mac.Write(nil)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func feishuSeverityTemplate(severity string) string {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case "CRITICAL":
		return "red"
	case "HIGH":
		return "orange"
	case "MEDIUM":
		return "yellow"
	case "LOW":
		return "green"
	case "INFO":
		return "grey"
	default:
		return "blue"
	}
}

// feishuSeverityLabel renders the severity in the same plain Chinese the rest
// of the card uses, keeping the English level in parentheses so it still lines
// up with the desktop UI, the audit rows, and the channel's min_severity
// setting.
func feishuSeverityLabel(severity string) string {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case "CRITICAL":
		return "严重 (CRITICAL)"
	case "HIGH":
		return "高 (HIGH)"
	case "MEDIUM":
		return "中 (MEDIUM)"
	case "LOW":
		return "低 (LOW)"
	case "INFO":
		return "提示 (INFO)"
	default:
		return severity
	}
}

// feishuActorLabel renders the audit actor (the component that raised the
// event) in plain Chinese. Unknown actors pass through unchanged.
func feishuActorLabel(actor string) string {
	switch strings.TrimSpace(actor) {
	case "defenseclaw-rescan":
		return "完整性重扫"
	case "defenseclaw-watcher":
		return "文件监控"
	case "defenseclaw-webhook":
		return "通知通道"
	case "defenseclaw":
		return "TraceBastion"
	default:
		return actor
	}
}

func feishuActionLabel(action string) string {
	a := strings.ToLower(strings.TrimSpace(action))
	switch {
	case a == "webhook-test":
		return "通道连通性测试"
	case a == "drift":
		return "配置漂移"
	case a == "rescan":
		return "完整性重扫"
	case strings.Contains(a, "guardrail-block"):
		return "LLM 护栏拦截"
	case strings.Contains(a, "connector-hook-repaired"):
		return "Hook 已被移除后自动恢复"
	case strings.Contains(a, "block"):
		return "已阻断"
	default:
		return action
	}
}

// driftChangeLabels is the closed vocabulary of drift change categories,
// rendered in the same plain Chinese the rest of the card uses. Keys mirror
// watcher.DriftType; the gateway cannot import internal/watcher (that would
// invert the dependency), so the mapping is duplicated here deliberately and
// kept exhaustive over the categories the watcher emits.
var driftChangeLabels = map[string]string{
	"content_change":      "内容被改动",
	"config_mutation":     "配置文件被改动",
	"dependency_change":   "依赖清单被改动",
	"new_endpoint":        "新增外联地址",
	"removed_endpoint":    "移除外联地址",
	"new_finding":         "新发现风险",
	"resolved_finding":    "风险已消除",
	"severity_escalation": "风险等级升高",
}

// feishuDriftDetailLines renders the structured drift summary as human-readable
// lines ("配置文件被改动 ×1"). Returns nil when the event carries no drift
// summary, so non-drift events keep showing their raw Details.
//
// This exists because the drift Details string is a JSON delta array: the audit
// redactor cannot classify it and replaces the whole thing with a
// `<redacted len=N sha=...>` placeholder, which chat clients then mangle into
// a bare "len=86 sha=". The structured summary is a closed vocabulary this
// package authored, so it can be shown verbatim.
func feishuDriftDetailLines(event audit.Event) []string {
	if len(event.Structured) == 0 {
		return nil
	}
	raw, ok := event.Structured["drift_changes"]
	if !ok {
		return nil
	}
	items, ok := raw.([]map[string]any)
	if !ok {
		// Tolerate a JSON round-trip that turned the slice into []any.
		generic, genericOK := raw.([]any)
		if !genericOK {
			return nil
		}
		items = make([]map[string]any, 0, len(generic))
		for _, g := range generic {
			if m, isMap := g.(map[string]any); isMap {
				items = append(items, m)
			}
		}
	}
	lines := make([]string, 0, len(items))
	for _, item := range items {
		kind, _ := item["type"].(string)
		if kind == "" {
			continue
		}
		label, known := driftChangeLabels[kind]
		if !known {
			label = kind
		}
		lines = append(lines, fmt.Sprintf("%s ×%d", label, intField(item["count"])))
	}
	if len(lines) == 0 {
		return nil
	}
	return lines
}

// feishuInspectDetailLines renders the inspect-lane (AgentRange) block summary
// as human-readable Chinese lines. The raw Details string for these events is a
// "severity=… confidence=… reason=… mode=…" token soup whose rule titles the
// sink redactor flattens into "<redacted … sha=…>", so an operator cannot see
// which rule actually fired. The structured summary is a closed vocabulary this
// package authored (rule ids + titles + confidence + mode), containing no file
// content, evidence or matched literals, so it can be rendered verbatim.
func feishuInspectDetailLines(event audit.Event) []string {
	if len(event.Structured) == 0 {
		return nil
	}
	raw, ok := event.Structured["inspect_summary"]
	if !ok {
		return nil
	}
	summary, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	var lines []string
	for _, rule := range mapSlice(summary["rules"]) {
		title, _ := rule["title"].(string)
		id, _ := rule["id"].(string)
		switch {
		case title != "" && id != "":
			lines = append(lines, fmt.Sprintf("· %s（%s）", title, id))
		case id != "":
			lines = append(lines, "· "+id)
		case title != "":
			lines = append(lines, "· "+title)
		}
	}
	if conf, ok := floatField(summary["confidence"]); ok && conf > 0 {
		lines = append(lines, fmt.Sprintf("置信度：%.0f%%", conf*100))
	}
	if mode, _ := summary["mode"].(string); strings.TrimSpace(mode) != "" {
		lines = append(lines, "处置："+feishuInspectModeLabel(mode))
	}
	if len(lines) == 0 {
		return nil
	}
	return lines
}

// feishuInspectModeLabel renders the guardrail mode in plain Chinese.
func feishuInspectModeLabel(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "action":
		return "已阻断（action 模式）"
	case "observe":
		return "观察未阻断（observe 模式）"
	default:
		return mode
	}
}

// mapSlice coerces a structured slice of maps that may have arrived as
// []map[string]any (in-process) or []any (after a JSON round-trip).
func mapSlice(raw any) []map[string]any {
	switch items := raw.(type) {
	case []map[string]any:
		return items
	case []any:
		out := make([]map[string]any, 0, len(items))
		for _, item := range items {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
}

// floatField coerces a structured numeric that may be float64, float32, int,
// int64 or json.Number.
func floatField(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		if f, err := n.Float64(); err == nil {
			return f, true
		}
	}
	return 0, false
}

// intField coerces a structured-payload count that may have arrived as int,
// int64, float64 (JSON round-trip), or json.Number.
func intField(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return int(i)
		}
	}
	return 0
}

func truncateForCard(value string, limit int) string {
	value = strings.TrimSpace(value)
	if limit <= 0 || len([]rune(value)) <= limit {
		return value
	}
	runes := []rune(value)
	return string(runes[:limit]) + "…"
}

// cardSafeText makes an audit detail string renderable in a Feishu card.
//
// Redaction placeholders look like `<redacted len=86 sha=abc12345>`. Feishu
// parses the card body as markdown-with-inline-HTML, so an angle-bracketed
// placeholder is consumed as an unknown tag and the operator sees a mutilated
// fragment ("len=86 sha=") instead of "this value was withheld". Swapping the
// angle brackets for guillemets keeps every character of the placeholder
// visible without introducing markup.
func cardSafeText(value string) string {
	if !strings.ContainsAny(value, "<>") {
		return value
	}
	value = strings.ReplaceAll(value, "<", "‹")
	return strings.ReplaceAll(value, ">", "›")
}

func feishuCardField(label, value string) map[string]any {
	return map[string]any{
		"is_short": true,
		"text":     map[string]any{"tag": "lark_md", "content": fmt.Sprintf("**%s**\n%s", label, value)},
	}
}

// formatFeishuPayload builds an interactive (card 1.0) message. Card 1.0 is
// deliberately chosen over card JSON 2.0: 2.0 needs Feishu client 7.20+ and
// older clients show only the title, which would hide a security alert. The
// title always contains "TraceBastion" so the optional custom-keyword security
// setting is satisfied out of the box.
func formatFeishuPayload(event audit.Event, secret string, ts int64) ([]byte, error) {
	severity := strings.ToUpper(strings.TrimSpace(event.Severity))
	if severity == "" {
		severity = "INFO"
	}
	icon := webexSeverityIcon(severity)
	title := fmt.Sprintf("%s TraceBastion · %s · %s", icon, severity, feishuActionLabel(event.Action))

	fields := []map[string]any{
		feishuCardField("动作", feishuActionLabel(event.Action)),
		feishuCardField("严重级别", feishuSeverityLabel(severity)),
	}
	if event.Target != "" {
		fields = append(fields, feishuCardField("目标", event.Target))
	}
	if event.Actor != "" {
		fields = append(fields, feishuCardField("主体", feishuActorLabel(event.Actor)))
	}
	if event.Connector != "" {
		fields = append(fields, feishuCardField("连接器", event.Connector))
	}
	if event.SessionID != "" {
		fields = append(fields, feishuCardField("会话", event.SessionID))
	}

	elements := []any{
		map[string]any{"tag": "div", "fields": fields},
	}
	// Inspect-lane (AgentRange) blocks and drift events both carry a
	// machine-readable summary; prefer it over the raw Details string, which
	// redaction flattens into an unreadable "<redacted len=N sha=...>"
	// placeholder. Inspect rows go first so their rule titles render cleanly.
	if lines := feishuInspectDetailLines(event); len(lines) > 0 {
		content := "**详情**\n" + strings.Join(lines, "\n")
		elements = append(elements, map[string]any{
			"tag":  "div",
			"text": map[string]any{"tag": "lark_md", "content": content},
		})
	} else if lines := feishuDriftDetailLines(event); len(lines) > 0 {
		content := "**详情**\n" + strings.Join(lines, "\n")
		elements = append(elements, map[string]any{
			"tag":  "div",
			"text": map[string]any{"tag": "lark_md", "content": content},
		})
	} else if details := truncateForCard(cardSafeText(event.Details), feishuCardDetailsLimit); details != "" {
		elements = append(elements, map[string]any{
			"tag":  "div",
			"text": map[string]any{"tag": "lark_md", "content": "**详情**\n" + details},
		})
	}
	elements = append(elements,
		map[string]any{"tag": "hr"},
		map[string]any{
			"tag": "note",
			"elements": []any{map[string]any{
				"tag": "plain_text",
				// Local time with an explicit zone label: the audit rows are UTC,
				// and a card that says "03:20" while the operator's clock says
				// "11:20" reads like the alert is six hours stale.
				"content": fmt.Sprintf("TraceBastion 运行时防护 · Event %s · %s",
					event.ID, event.Timestamp.Local().Format("2006-01-02 15:04:05 MST")),
			}},
		},
	)

	payload := map[string]any{
		"msg_type": "interactive",
		"card": map[string]any{
			"config":   map[string]any{"wide_screen_mode": true},
			"header":   map[string]any{"template": feishuSeverityTemplate(severity), "title": map[string]any{"tag": "plain_text", "content": title}},
			"elements": elements,
		},
	}
	if secret != "" {
		payload["timestamp"] = strconv.FormatInt(ts, 10)
		payload["sign"] = feishuSign(secret, ts)
	}
	return json.Marshal(payload)
}
