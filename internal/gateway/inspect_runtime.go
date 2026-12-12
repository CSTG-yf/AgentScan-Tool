package gateway

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/detection"
	"github.com/defenseclaw/defenseclaw/internal/redaction"
	"github.com/google/uuid"
)

// Runtime context is optional; legacy inspect clients keep their old contract.
// The normal tokenAuth middleware protects both inspect and result routes.
type InspectRuntimeContext struct {
	Connector   string                     `json:"connector"`
	SessionID   string                     `json:"session_id"`
	TraceID     string                     `json:"trace_id"`
	CallID      string                     `json:"call_id"`
	EventID     string                     `json:"event_id"`
	ProxyKind   string                     `json:"proxy_kind"`
	Phase       string                     `json:"phase"`
	Operation   string                     `json:"operation"`
	ToolName    string                     `json:"tool_name,omitempty"`
	MCPServer   string                     `json:"mcp_server,omitempty"`
	HTTPMethod  string                     `json:"http_method"`
	HTTPPath    string                     `json:"http_path"`
	Target      string                     `json:"target"`
	StackSource string                     `json:"stack_source,omitempty"`
	StackFrames []InspectRuntimeStackFrame `json:"stack_frames,omitempty"`
}

type InspectRuntimeStackFrame struct {
	File     string `json:"file"`
	Function string `json:"function"`
	Line     int    `json:"line"`
}

func (c *InspectRuntimeContext) validate(r *http.Request) error {
	if c.Connector != "agentrange" || r.Header.Get("X-DefenseClaw-Connector") != "agentrange" {
		return fmt.Errorf("runtime context requires authenticated AgentRange connector")
	}
	if _, err := uuid.Parse(c.CallID); err != nil {
		return fmt.Errorf("invalid call_id")
	}
	if _, err := uuid.Parse(c.EventID); err != nil {
		return fmt.Errorf("invalid event_id")
	}
	switch c.ProxyKind {
	case "opspilot", "langflow", "llm", "mcp":
	default:
		return fmt.Errorf("invalid proxy_kind")
	}
	switch c.Phase {
	case "pre", "post", "result":
	default:
		return fmt.Errorf("invalid phase")
	}
	if c.SessionID == "" || c.TraceID == "" {
		return fmt.Errorf("session_id and trace_id required")
	}
	for _, v := range []string{c.SessionID, c.TraceID, c.Operation, c.ToolName, c.MCPServer, c.HTTPMethod, c.HTTPPath, c.Target} {
		if len(v) > 1024 || strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("invalid runtime metadata")
		}
	}
	if len(c.StackFrames) > 16 {
		return fmt.Errorf("too many runtime stack frames")
	}
	if len(c.StackFrames) > 0 && c.StackSource != "python.traceback" {
		return fmt.Errorf("unsupported runtime stack source")
	}
	if len(c.StackFrames) == 0 && c.StackSource != "" {
		return fmt.Errorf("runtime stack source has no frames")
	}
	for _, frame := range c.StackFrames {
		cleanPath := path.Clean(frame.File)
		if frame.File == "" || len(frame.File) > 256 || cleanPath != frame.File || strings.HasPrefix(frame.File, "/") || strings.ContainsAny(frame.File, "\\:\r\n\x00") {
			return fmt.Errorf("invalid runtime stack file")
		}
		if !(strings.HasPrefix(frame.File, "api/") || strings.HasPrefix(frame.File, "policy/") || strings.HasPrefix(frame.File, "skills/")) {
			return fmt.Errorf("runtime stack file is outside application modules")
		}
		if !runtimeStackFunctionPattern.MatchString(frame.Function) || frame.Line < 1 || frame.Line > 10_000_000 {
			return fmt.Errorf("invalid runtime stack frame")
		}
	}
	return nil
}

var runtimeLabelPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.:/-]{0,159}$`)
var runtimeStackFunctionPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

func safeRuntimeLabel(value string) string {
	if value == "" {
		return ""
	}
	if runtimeLabelPattern.MatchString(value) && redaction.AssertNoCredentials(value) == nil {
		return value
	}
	return redaction.ForSinkMessageContent(value)
}

func (c *InspectRuntimeContext) key() string {
	return "inspect:agentrange:" + c.ProxyKind + ":" + c.EventID
}

func logSlowInspectRuntime(callID, stage string, started time.Time) {
	if elapsed := time.Since(started); elapsed >= 100*time.Millisecond {
		log.Printf("[inspect-runtime] slow call=%s stage=%s elapsed=%s", callID, stage, elapsed)
	}
}

func (a *APIServer) beginInspectRuntime(w http.ResponseWriter, r *http.Request, c *InspectRuntimeContext, session string) (int64, bool) {
	if c == nil {
		return 0, true
	}
	if err := c.validate(r); err != nil || (session != "" && session != c.SessionID) {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid runtime context"})
		return 0, false
	}
	if c.Phase == "result" {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "result context is not an inspect request"})
		return 0, false
	}
	expectedPhase := "pre"
	if strings.HasSuffix(r.URL.Path, "/response") || strings.HasSuffix(r.URL.Path, "/tool-response") {
		expectedPhase = "post"
	}
	if c.Phase != expectedPhase {
		a.writeJSON(w, 400, map[string]string{"error": "inspection phase does not match endpoint"})
		return 0, false
	}
	if a.store == nil {
		w.Header().Set("X-DefenseClaw-Runtime-Status", "unavailable")
		log.Printf("[inspect-runtime] store unavailable")
		return 0, true
	}
	kind := audit.RuntimeEventContentInspected
	tool := c.ToolName
	if c.ProxyKind == "opspilot" && c.Phase == "pre" {
		kind = audit.RuntimeEventPromptSubmit
	}
	if c.ProxyKind == "mcp" || strings.HasSuffix(r.URL.Path, "/tool") || strings.HasSuffix(r.URL.Path, "/tool-response") || (c.ProxyKind == "langflow" && strings.Split(c.HTTPPath, "?")[0] == "/api/v1/validate/code") {
		kind = audit.RuntimeEventToolPreCall
		if c.Phase == "post" {
			kind = audit.RuntimeEventToolPostCall
		}
		if c.ProxyKind == "langflow" {
			tool = "langflow.validate_code"
		}
	}
	started := time.Now()
	attributes := map[string]any{"connector": "agentrange", "call_id": c.CallID, "phase": c.Phase, "proxy_kind": c.ProxyKind, "pre_call_block_capable": kind == audit.RuntimeEventToolPreCall && c.ProxyKind == "mcp" && c.Phase == "pre", "inspection_status": "pending", "http_method": c.HTTPMethod, "http_path": redaction.ForSinkMessageContent(strings.Split(c.HTTPPath, "?")[0])}
	if len(c.StackFrames) > 0 {
		attributes["stack_source"] = c.StackSource
		attributes["stack_frames"] = c.StackFrames
	}
	id, err := a.store.RecordAgentRangeRuntimeEvent(audit.RuntimeEventInput{
		IngestKey: c.key(), EventType: kind, EventSource: audit.RuntimeSourceGuardrail,
		// Agent identity is server-owned; request context cannot impersonate
		// an arbitrary canonical inventory id or executable.
		AgentName: "AgentRange / OpsPilot", SessionID: c.SessionID, TraceID: c.TraceID,
		Operation: safeRuntimeLabel(c.Operation), Target: safeRuntimeLabel(c.ProxyKind),
		ToolName: safeRuntimeLabel(tool), MCPServer: safeRuntimeLabel(c.MCPServer),
		Outcome: "observed", Timestamp: time.Now().UTC(),
		Attributes: attributes,
	})
	logSlowInspectRuntime(c.CallID, "record", started)
	if err != nil {
		w.Header().Set("X-DefenseClaw-Runtime-Status", "failed")
		log.Printf("[inspect-runtime] begin call=%s: %v", c.CallID, err)
		return 0, true
	}
	started = time.Now()
	existing, exists, readErr := a.store.GetRuntimeEvent(id)
	logSlowInspectRuntime(c.CallID, "read", started)
	if readErr != nil || !exists {
		w.Header().Set("X-DefenseClaw-Runtime-Status", "failed")
		log.Printf("[inspect-runtime] begin read failed event=%d: %v", id, readErr)
		return 0, true
	}
	if existing.SessionID != c.SessionID || existing.Attributes["call_id"] != c.CallID {
		a.writeJSON(w, http.StatusConflict, map[string]string{"error": "runtime event id belongs to another operation"})
		return 0, false
	}
	w.Header().Set("X-DefenseClaw-Runtime-Event-Id", fmt.Sprint(id))
	return id, true
}

func (a *APIServer) completeInspectRuntime(w http.ResponseWriter, id int64, v *ToolInspectVerdict) {
	if id <= 0 || v == nil {
		return
	}
	findings := make([]detection.InspectFinding, 0, len(v.DetailedFindings))
	for _, f := range v.DetailedFindings {
		findings = append(findings, detection.InspectFinding{RuleID: f.RuleID, Severity: f.Severity, Confidence: f.Confidence, Tags: f.Tags})
	}
	// Block is still a prevention decision here. Only the sidecar result
	// confirms that forwarding/delivery was actually denied.
	outcome := "allowed"
	if len(findings) > 0 {
		outcome = "flagged"
	}
	started := time.Now()
	err := a.store.CompleteRuntimeInspection(id, outcome, v.Severity, v.Confidence, map[string]any{
		"inspection_status": "complete", "inspect_findings": findings, "action": v.Action,
		"raw_action": v.RawAction, "inspection_mode": v.Mode, "would_block": v.WouldBlock,
	})
	if elapsed := time.Since(started); elapsed >= 100*time.Millisecond {
		log.Printf("[inspect-runtime] slow event=%d stage=complete elapsed=%s", id, elapsed)
	}
	if err == nil {
		started = time.Now()
		engine := activeDetectionEngine()
		if engine == nil || activeRuntimeEventStore() != a.store {
			err = fmt.Errorf("runtime engine unavailable for inspect store")
		} else {
			err = engine.EvaluateEventWithError(id)
		}
		if elapsed := time.Since(started); elapsed >= 100*time.Millisecond {
			log.Printf("[inspect-runtime] slow event=%d stage=evaluate elapsed=%s", id, elapsed)
		}
	}
	if err != nil {
		w.Header().Set("X-DefenseClaw-Runtime-Status", "failed")
		log.Printf("[inspect-runtime] complete event=%d: %v", id, err)
	} else {
		w.Header().Set("X-DefenseClaw-Runtime-Status", "recorded")
	}
}

func (a *APIServer) failInspectRuntime(id int64) {
	if id <= 0 {
		return
	}
	if err := a.store.CompleteRuntimeInspection(id, "error", "NONE", 0, map[string]any{"inspection_status": "error", "inspection_error": "scan timeout"}); err != nil {
		log.Printf("[inspect-runtime] fail event=%d: %v", id, err)
	}
}

// Audit is a separate sink of the request/check, never an event source.
func (a *APIServer) logInspectAudit(r *http.Request, c *InspectRuntimeContext, id int64, action, target, details string, v *ToolInspectVerdict) {
	if c == nil {
		if a.logger != nil {
			if err := a.logger.LogActionCtx(r.Context(), action, target, details); err != nil {
				log.Printf("[inspect-audit] write failed: %v", err)
			}
		}
		return
	}
	var ev audit.BehaviorEvent
	if a.store != nil && id > 0 {
		started := time.Now()
		ev, _, _ = a.store.GetRuntimeEvent(id)
		logSlowInspectRuntime(c.CallID, "audit-read", started)
	}
	started := time.Now()
	err := persistAuditEvent(a.logger, a.store, audit.Event{Action: action, Target: safeRuntimeLabel(target), Actor: "inspect", Details: details,
		AgentName: "AgentRange / OpsPilot", CanonicalAgentID: ev.CanonicalAgentID, Connector: "agentrange", SessionID: c.SessionID, TraceID: c.TraceID,
		Severity: v.Severity, Structured: map[string]any{"call_id": c.CallID, "behavior_event_id": id, "stage": c.Phase, "decision": v.Action, "raw_action": v.RawAction, "mode": v.Mode, "would_block": v.WouldBlock, "reason": redaction.ForSinkReason(v.Reason)}})
	logSlowInspectRuntime(c.CallID, "audit-write", started)
	if err != nil {
		log.Printf("[inspect-audit] call=%s write failed: %v", c.CallID, err)
	}

	// External alerting for the inspect lane. This is the single audit choke
	// point shared by all four /api/v1/inspect/* handlers, and it is the lane
	// the AgentRange sidecar drives — the LLM-proxy lane dispatches its own
	// blocks in proxy.go. Dispatch only on an enforced block (v.Action ==
	// "block"); observe-mode would-blocks deliberately stay alert-free so the
	// notification surface tracks real enforcement, not observations.
	if v != nil && v.Action == "block" {
		if d := a.webhookSnapshot(); d != nil {
			// Build a small, closed summary for the chat card (rule titles +
			// ids + confidence + mode). It carries no file content, evidence or
			// matched literals, so the card renderer can print it verbatim
			// instead of the redacted "severity=... reason=<redacted sha=...>"
			// token soup the raw Details field would otherwise produce.
			rules := make([]map[string]any, 0, len(v.Findings))
			for _, f := range v.Findings {
				id, title := f, ""
				if i := strings.IndexByte(f, ':'); i >= 0 {
					id, title = strings.TrimSpace(f[:i]), strings.TrimSpace(f[i+1:])
				}
				if id == "" {
					continue
				}
				rules = append(rules, map[string]any{"id": id, "title": title})
			}
			d.Dispatch(audit.Event{
				Timestamp: time.Now().UTC(),
				Action:    action,
				Target:    safeRuntimeLabel(target),
				Actor:     "AgentRange",
				Details: fmt.Sprintf("severity=%s confidence=%.2f reason=%s mode=%s",
					v.Severity, v.Confidence, redaction.ForSinkReason(v.Reason), v.Mode),
				Severity:  v.Severity,
				Connector: "agentrange",
				SessionID: c.SessionID,
				Structured: map[string]any{
					"inspect_summary": map[string]any{
						"rules":      rules,
						"confidence": v.Confidence,
						"mode":       v.Mode,
					},
				},
			})
		}
	}
}

type inspectRuntimeResult struct {
	Context            InspectRuntimeContext `json:"runtime_context"`
	Outcome            string                `json:"outcome"`
	HTTPStatus         int                   `json:"http_status,omitempty"`
	InspectionEventIDs []string              `json:"inspection_event_ids,omitempty"`
}

func (a *APIServer) handleInspectRuntimeResult(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		a.writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	if a.store == nil {
		a.writeJSON(w, 503, map[string]string{"error": "runtime store unavailable"})
		return
	}
	var req inspectRuntimeResult
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		a.writeJSON(w, 400, map[string]string{"error": "invalid JSON"})
		return
	}
	c := req.Context
	if err := c.validate(r); err != nil || c.Phase != "result" {
		a.writeJSON(w, 400, map[string]string{"error": "invalid runtime context"})
		return
	}
	switch req.Outcome {
	case "rejected", "response_received", "forward_failed", "response_blocked":
	default:
		a.writeJSON(w, 400, map[string]string{"error": "invalid outcome"})
		return
	}
	if len(req.InspectionEventIDs) > 64 || req.HTTPStatus < 0 || req.HTTPStatus > 599 {
		a.writeJSON(w, 400, map[string]string{"error": "invalid result metadata"})
		return
	}
	var inspected []audit.BehaviorEvent
	for _, eventID := range req.InspectionEventIDs {
		if _, err := uuid.Parse(eventID); err != nil {
			a.writeJSON(w, 400, map[string]string{"error": "invalid inspection event id"})
			return
		}
		key := "inspect:agentrange:" + c.ProxyKind + ":" + eventID
		ev, ok, err := a.store.RuntimeEventByIngestKey(key)
		if err != nil || !ok {
			a.writeJSON(w, 409, map[string]string{"error": "inspection event unavailable; retry original check"})
			return
		}
		if ev.SessionID != c.SessionID || ev.Attributes["call_id"] != c.CallID {
			a.writeJSON(w, 400, map[string]string{"error": "result does not own inspection"})
			return
		}
		inspected = append(inspected, ev)
	}
	outcome := "observed"
	if req.Outcome == "forward_failed" {
		outcome = "error"
	}
	if req.Outcome == "rejected" || req.Outcome == "response_blocked" {
		outcome = "blocked"
	}
	id, err := a.store.RecordAgentRangeRuntimeEvent(audit.RuntimeEventInput{IngestKey: c.key(), EventType: audit.RuntimeEventContentInspected, EventSource: audit.RuntimeSourceProxy, AgentName: "AgentRange / OpsPilot", SessionID: c.SessionID, TraceID: c.TraceID, Operation: "proxy.result", Outcome: outcome, Target: safeRuntimeLabel(c.ProxyKind), Attributes: map[string]any{"connector": "agentrange", "call_id": c.CallID, "phase": "result", "proxy_kind": c.ProxyKind, "operation_result": req.Outcome, "http_status": req.HTTPStatus, "inspection_event_ids": req.InspectionEventIDs}})
	if err == nil {
		ev, exists, readErr := a.store.GetRuntimeEvent(id)
		if readErr != nil || !exists {
			err = fmt.Errorf("result event unavailable")
		} else if ev.SessionID != c.SessionID || ev.Attributes["call_id"] != c.CallID || ev.Attributes["operation_result"] != req.Outcome {
			a.writeJSON(w, 409, map[string]string{"error": "result id conflicts with an existing operation result"})
			return
		}
	}
	if err == nil {
		engine := activeDetectionEngine()
		if engine == nil || activeRuntimeEventStore() != a.store {
			err = fmt.Errorf("detection engine unavailable")
		} else {
			for _, ev := range inspected {
				if ev.Attributes["inspection_status"] == "complete" {
					if err = engine.EvaluateEventWithError(ev.ID); err != nil {
						break
					}
				}
			}
		}
	}
	if err == nil && (req.Outcome == "rejected" || req.Outcome == "response_blocked") && len(inspected) > 0 {
		err = a.store.ConfirmInspectionBlocked(inspected[len(inspected)-1].ID)
	}
	if err != nil {
		log.Printf("[inspect-runtime] result call=%s: %v", c.CallID, err)
		a.writeJSON(w, 503, map[string]string{"error": "runtime result persistence or evaluation failed"})
		return
	}
	a.writeJSON(w, 200, map[string]any{"status": "recorded", "event_id": id})
}
