// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
)

// Golden vector from the Feishu custom-bot signing algorithm: the key is
// "<timestamp>\n<secret>", the message is empty, and the result is base64.
// Cross-checked against Python hmac and .NET HMACSHA256.
func TestFeishuSignMatchesGoldenVector(t *testing.T) {
	const want = "l1N0gAcBjdwBvGm1xMjOF0XSyaLRpR7tuO5dHfhAYc8="
	if got := feishuSign("demo", 1599360473); got != want {
		t.Fatalf("feishuSign = %q, want %q", got, want)
	}
}

func TestFormatFeishuPayloadIsInteractiveCard(t *testing.T) {
	event := audit.Event{
		ID:        "evt-1",
		Timestamp: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC),
		Action:    "guardrail-block",
		Target:    "anthropic/claude-sonnet",
		Actor:     "defenseclaw-guardrail",
		Details:   "direction=prompt findings=2",
		Severity:  "CRITICAL",
		Connector: "claudecode",
	}
	payload, err := formatFeishuPayload(event, "", 1)
	if err != nil {
		t.Fatalf("formatFeishuPayload: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal(payload, &body); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if body["msg_type"] != "interactive" {
		t.Fatalf("msg_type = %v, want interactive", body["msg_type"])
	}
	if _, ok := body["sign"]; ok {
		t.Fatal("unsigned payload must not carry a sign field")
	}
	card, ok := body["card"].(map[string]any)
	if !ok {
		t.Fatalf("card missing: %#v", body["card"])
	}
	header, ok := card["header"].(map[string]any)
	if !ok {
		t.Fatalf("card.header missing: %#v", card["header"])
	}
	if header["template"] != "red" {
		t.Fatalf("CRITICAL template = %v, want red", header["template"])
	}
	title, _ := header["title"].(map[string]any)
	if content, _ := title["content"].(string); !strings.Contains(content, "TraceBastion") {
		// The custom-keyword security setting requires this token in the text.
		t.Fatalf("title %q must contain TraceBastion", content)
	}
	if !strings.Contains(string(payload), "LLM 护栏拦截") {
		t.Fatalf("payload should carry a human-readable action label: %s", payload)
	}
	// The footer must show the operator's own clock. Rendering UTC made a card
	// arriving at 11:20 look six hours stale to anyone in Asia/Shanghai.
	local := event.Timestamp.Local().Format("2006-01-02 15:04:05 MST")
	if !strings.Contains(string(payload), local) {
		t.Fatalf("payload should carry the local timestamp %q: %s", local, payload)
	}

	signed, err := formatFeishuPayload(event, "secret", 1599360473)
	if err != nil {
		t.Fatalf("formatFeishuPayload signed: %v", err)
	}
	var signedBody map[string]any
	if err := json.Unmarshal(signed, &signedBody); err != nil {
		t.Fatalf("unmarshal signed payload: %v", err)
	}
	if signedBody["timestamp"] != "1599360473" {
		t.Fatalf("timestamp = %v, want 1599360473", signedBody["timestamp"])
	}
	if signedBody["sign"] != feishuSign("secret", 1599360473) {
		t.Fatalf("sign = %v does not match feishuSign", signedBody["sign"])
	}
}

// Feishu answers HTTP 200 even when it rejects a message; a dispatcher that
// trusts the status code would silently swallow every rejected alert.
func TestChannelResponseResultFeishuFalseSuccess(t *testing.T) {
	cases := []struct {
		name      string
		body      string
		ok        bool
		retryable bool
	}{
		{"success", `{"code":0,"msg":"success","data":{}}`, true, false},
		{"legacy success", `{"StatusCode":0,"StatusMessage":"success"}`, true, false},
		{"bad signature", `{"code":19021,"msg":"sign match fail"}`, false, false},
		{"ip not allowed", `{"code":19022,"msg":"ip not allowed"}`, false, false},
		{"keyword missing", `{"code":19024,"msg":"key_words not match"}`, false, false},
		{"bad token", `{"code":19001,"msg":"param invalid"}`, false, false},
		{"rate limited", `{"code":11232,"msg":"frequency limited"}`, false, true},
		{"non-json body", `<html>proxy error</html>`, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, retryable, detail := channelResponseResult("feishu", []byte(tc.body))
			if ok != tc.ok || retryable != tc.retryable {
				t.Fatalf("ok=%v retryable=%v detail=%q, want ok=%v retryable=%v",
					ok, retryable, detail, tc.ok, tc.retryable)
			}
		})
	}
	// Other channels keep the plain 2xx-means-ok contract.
	if ok, _, _ := channelResponseResult("generic", []byte(`{"code":19021}`)); !ok {
		t.Fatal("non-feishu channels must not parse a business code")
	}
}

func TestCategorizeActionHookRepaired(t *testing.T) {
	if got := categorizeAction("connector-hook-repaired"); got != "hook" {
		t.Fatalf("categorizeAction(connector-hook-repaired) = %q, want hook", got)
	}
	// guardrail-block must keep landing in guardrail, not block: existing
	// configurations filter on that distinction.
	if got := categorizeAction("guardrail-block"); got != "guardrail" {
		t.Fatalf("categorizeAction(guardrail-block) = %q, want guardrail", got)
	}
	if got := categorizeAction("block"); got != "block" {
		t.Fatalf("categorizeAction(block) = %q, want block", got)
	}
}

// The inspect lane (AgentRange) dispatches blocks through the same dispatcher
// the proxy lane uses; both must land in the "block" event category so a
// channel filtered to blocks still fires.
func TestInspectBlockCategorizesAsBlock(t *testing.T) {
	for _, action := range []string{"inspect-tool-block", "inspect-request-block", "inspect-tool-response-block"} {
		if got := categorizeAction(action); got != "block" {
			t.Fatalf("categorizeAction(%q) = %q, want block", action, got)
		}
	}
}

// The inspect-lane block card must show readable Chinese rule titles, not the
// "severity=… reason=<redacted … sha=…>" token soup the raw Details field holds.
func TestFeishuInspectDetailLines(t *testing.T) {
	event := audit.Event{
		Action:    "inspect-tool-block",
		Severity:  "CRITICAL",
		Connector: "agentrange",
		Details:   "severity=CRITICAL confidence=0.77 reason=<redacted len=33 sha=deadbeef> mode=action",
		Structured: map[string]any{
			"inspect_summary": map[string]any{
				"rules": []map[string]any{
					{"id": "CMD-PY-SUBPROCESS-SHELL", "title": "Python subprocess with shell=True"},
					{"id": "CMD-PYTHON-C", "title": "Python inline execution"},
				},
				"confidence": 0.768,
				"mode":       "action",
			},
		},
	}
	joined := strings.Join(feishuInspectDetailLines(event), "\n")
	for _, want := range []string{
		"Python subprocess with shell=True（CMD-PY-SUBPROCESS-SHELL）",
		"Python inline execution（CMD-PYTHON-C）",
		"置信度：77%",
		"处置：已阻断（action 模式）",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("inspect detail missing %q; got:\n%s", want, joined)
		}
	}

	payload, err := formatFeishuPayload(event, "", 1700000000)
	if err != nil {
		t.Fatalf("formatFeishuPayload: %v", err)
	}
	body := string(payload)
	if !strings.Contains(body, "Python subprocess with shell=True") {
		t.Fatalf("card missing readable rule title; body=%s", body)
	}
	if strings.Contains(body, "sha=") || strings.Contains(body, "severity=") {
		t.Fatalf("card leaked raw token soup into 详情: %s", body)
	}
}

func webhookSettingsCall(t *testing.T, api *APIServer, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Authorization", "Bearer settings-test-token")
	rec := httptest.NewRecorder()
	if path == "/api/v1/settings/webhooks/test" {
		api.handleWebhookTest(rec, req)
	} else {
		api.handleWebhookSettings(rec, req)
	}
	return rec
}

func TestWebhookSettingsPersistMaskAndSecretFile(t *testing.T) {
	t.Setenv("DEFENSECLAW_WEBHOOK_ALLOW_LOCALHOST", "1")
	api, configPath := testSystemSettingsAPI(t)

	get := webhookSettingsCall(t, api, http.MethodGet, "/api/v1/settings/webhooks", "")
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"supportedTypes"`) {
		t.Fatalf("GET status=%d body=%s", get.Code, get.Body.String())
	}

	body := `{"channels":[{"name":"feishu-secops","type":"feishu",` +
		`"url":"http://127.0.0.1:9911/open-apis/bot/v2/hook/abcd-secret-token",` +
		`"secret":"signing-secret","minSeverity":"HIGH","events":["block","guardrail"],` +
		`"cooldownSeconds":120,"enabled":true}]}`
	put := webhookSettingsCall(t, api, http.MethodPut, "/api/v1/settings/webhooks", body)
	if put.Code != http.StatusOK || !strings.Contains(put.Body.String(), `"live":true`) {
		t.Fatalf("PUT status=%d body=%s", put.Code, put.Body.String())
	}
	if strings.Contains(put.Body.String(), "abcd-secret-token") {
		t.Fatalf("PUT response leaked the webhook URL: %s", put.Body.String())
	}
	if strings.Contains(put.Body.String(), "signing-secret") {
		t.Fatalf("PUT response leaked the signing secret: %s", put.Body.String())
	}

	loaded, err := config.LoadFromFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Webhooks) != 1 {
		t.Fatalf("webhooks persisted = %d, want 1", len(loaded.Webhooks))
	}
	saved := loaded.Webhooks[0]
	if saved.Type != "feishu" || saved.MinSeverity != "HIGH" || *saved.CooldownSeconds != 120 {
		t.Fatalf("webhook not persisted correctly: %+v", saved)
	}
	if saved.SecretFile == "" {
		t.Fatal("secret must be stored in a file, not inline")
	}
	if strings.Contains(readFileOrEmpty(t, configPath), "signing-secret") {
		t.Fatal("config.yaml must not contain the signing secret")
	}
	raw := readFileOrEmpty(t, saved.SecretFile)
	if strings.TrimSpace(raw) != "signing-secret" {
		t.Fatalf("secret file contents = %q", raw)
	}
	if saved.ResolvedSecret() != "signing-secret" {
		t.Fatalf("ResolvedSecret = %q", saved.ResolvedSecret())
	}

	// The list must be masked and the secret only reported as present.
	after := webhookSettingsCall(t, api, http.MethodGet, "/api/v1/settings/webhooks", "")
	view := after.Body.String()
	if !strings.Contains(view, `"hasSecret":true`) || !strings.Contains(view, `"secretSource":"file"`) {
		t.Fatalf("GET after save missing secret metadata: %s", view)
	}
	if strings.Contains(view, "abcd-secret-token") {
		t.Fatalf("GET leaked the webhook URL: %s", view)
	}
	if !strings.Contains(view, "http://127.0.0.1:9911/***") {
		t.Fatalf("GET did not mask the URL path: %s", view)
	}

	// Omitting "secret" on a later save keeps the stored file.
	keep := strings.Replace(body, `"secret":"signing-secret",`, "", 1)
	if rec := webhookSettingsCall(t, api, http.MethodPut, "/api/v1/settings/webhooks", keep); rec.Code != http.StatusOK {
		t.Fatalf("PUT keep status=%d body=%s", rec.Code, rec.Body.String())
	}
	reloaded, err := config.LoadFromFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Webhooks[0].ResolvedSecret() != "signing-secret" {
		t.Fatal("omitting secret must preserve the stored secret")
	}

	// An explicit empty string clears it and removes the managed file.
	clearBody := strings.Replace(body, `"secret":"signing-secret"`, `"secret":""`, 1)
	if rec := webhookSettingsCall(t, api, http.MethodPut, "/api/v1/settings/webhooks", clearBody); rec.Code != http.StatusOK {
		t.Fatalf("PUT clear status=%d body=%s", rec.Code, rec.Body.String())
	}
	cleared, err := config.LoadFromFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cleared.Webhooks[0].ResolvedSecret() != "" {
		t.Fatal("clearing the secret must remove it")
	}
	if _, statErr := os.Stat(saved.SecretFile); !os.IsNotExist(statErr) {
		t.Fatalf("managed secret file should be removed, stat err=%v", statErr)
	}
}

func TestWebhookSettingsRejectsBadInput(t *testing.T) {
	t.Setenv("DEFENSECLAW_WEBHOOK_ALLOW_LOCALHOST", "1")
	api, _ := testSystemSettingsAPI(t)

	cases := map[string]string{
		"unsafe url":  `{"channels":[{"name":"a","type":"feishu","url":"http://169.254.169.254/latest","enabled":true}]}`,
		"bad type":    `{"channels":[{"name":"a","type":"telegram","url":"http://127.0.0.1:9/hook","enabled":true}]}`,
		"bad event":   `{"channels":[{"name":"a","type":"feishu","url":"http://127.0.0.1:9/hook","events":["nope"],"enabled":true}]}`,
		"bad name":    `{"channels":[{"name":"bad\u0000name","type":"feishu","url":"http://127.0.0.1:9/hook","enabled":true}]}`,
		"duplicate":   `{"channels":[{"name":"a","type":"feishu","url":"http://127.0.0.1:9/hook","enabled":true},{"name":"a","type":"feishu","url":"http://127.0.0.1:9/hook","enabled":true}]}`,
		"bad sev":     `{"channels":[{"name":"a","type":"feishu","url":"http://127.0.0.1:9/hook","minSeverity":"ULTRA","enabled":true}]}`,
		"missing url": `{"channels":[{"name":"a","type":"feishu","enabled":true}]}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			rec := webhookSettingsCall(t, api, http.MethodPut, "/api/v1/settings/webhooks", body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status=%d, want 400 (body=%s)", rec.Code, rec.Body.String())
			}
		})
	}

	unauthorized := httptest.NewRequest(http.MethodPut, "/api/v1/settings/webhooks",
		strings.NewReader(`{"channels":[]}`))
	rec := httptest.NewRecorder()
	api.handleWebhookSettings(rec, unauthorized)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unauthorized PUT status=%d, want 403", rec.Code)
	}
}

// The test button must report the channel's own verdict, not the HTTP status.
func TestWebhookTestEndpointReportsFeishuCode(t *testing.T) {
	t.Setenv("DEFENSECLAW_WEBHOOK_ALLOW_LOCALHOST", "1")

	reject := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":19021,"msg":"sign match fail or timestamp is not within one hour from current time"}`))
	}))
	defer reject.Close()
	accept := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"msg":"success","data":{}}`))
	}))
	defer accept.Close()

	api, _ := testSystemSettingsAPI(t)

	rec := webhookSettingsCall(t, api, http.MethodPost, "/api/v1/settings/webhooks/test",
		`{"name":"x","type":"feishu","url":"`+reject.URL+`/hook","secret":"wrong"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("test status=%d body=%s", rec.Code, rec.Body.String())
	}
	var rejected webhookTestResult
	if err := json.Unmarshal(rec.Body.Bytes(), &rejected); err != nil {
		t.Fatal(err)
	}
	if rejected.OK {
		t.Fatal("19021 must not be reported as success")
	}
	if rejected.Code == nil || *rejected.Code != 19021 {
		t.Fatalf("code = %v, want 19021", rejected.Code)
	}
	if strings.Contains(rec.Body.String(), "/hook") {
		t.Fatalf("response leaked the webhook URL: %s", rec.Body.String())
	}

	rec = webhookSettingsCall(t, api, http.MethodPost, "/api/v1/settings/webhooks/test",
		`{"name":"x","type":"feishu","url":"`+accept.URL+`/hook"}`)
	var accepted webhookTestResult
	if err := json.Unmarshal(rec.Body.Bytes(), &accepted); err != nil {
		t.Fatal(err)
	}
	if !accepted.OK {
		t.Fatalf("expected success, got %+v", accepted)
	}
}

func TestWebhookSettingsKeepsURLWhenBlankOnEdit(t *testing.T) {
	t.Setenv("DEFENSECLAW_WEBHOOK_ALLOW_LOCALHOST", "1")
	api, configPath := testSystemSettingsAPI(t)

	create := `{"channels":[{"name":"a","type":"feishu","url":"http://127.0.0.1:9912/hook/tok-1","enabled":true}]}`
	if rec := webhookSettingsCall(t, api, http.MethodPut, "/api/v1/settings/webhooks", create); rec.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	// The list only ever exposes a masked URL, so the desktop resubmits url:""
	// for an existing channel; that must mean "keep the stored address".
	edit := `{"channels":[{"name":"a","type":"feishu","url":"","cooldownSeconds":600,"enabled":false}]}`
	if rec := webhookSettingsCall(t, api, http.MethodPut, "/api/v1/settings/webhooks", edit); rec.Code != http.StatusOK {
		t.Fatalf("edit status=%d body=%s", rec.Code, rec.Body.String())
	}
	loaded, err := config.LoadFromFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Webhooks[0].URL != "http://127.0.0.1:9912/hook/tok-1" {
		t.Fatalf("url changed to %q", loaded.Webhooks[0].URL)
	}
	if *loaded.Webhooks[0].CooldownSeconds != 600 || loaded.Webhooks[0].Enabled {
		t.Fatalf("other fields not applied: %+v", loaded.Webhooks[0])
	}
}

// A channel name is a display label, so Chinese and spaces must be accepted; the
// secret file name is derived separately and must stay filesystem-safe.
func TestWebhookChannelAcceptsNonASCIIName(t *testing.T) {
	t.Setenv("DEFENSECLAW_WEBHOOK_ALLOW_LOCALHOST", "1")
	api, configPath := testSystemSettingsAPI(t)

	body := `{"channels":[{"name":"飞书 安全群","type":"feishu",` +
		`"url":"http://127.0.0.1:9913/hook/tok","secret":"s3cret","enabled":true}]}`
	if rec := webhookSettingsCall(t, api, http.MethodPut, "/api/v1/settings/webhooks", body); rec.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", rec.Code, rec.Body.String())
	}
	loaded, err := config.LoadFromFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Webhooks) != 1 || loaded.Webhooks[0].Name != "飞书 安全群" {
		t.Fatalf("name not persisted: %+v", loaded.Webhooks)
	}
	secretFile := loaded.Webhooks[0].SecretFile
	if secretFile == "" || filepath.Dir(secretFile) != filepath.Join(api.runtimeConfigSnapshot().DataDir, "secrets") {
		t.Fatalf("secret file not inside the secrets dir: %q", secretFile)
	}
	if loaded.Webhooks[0].ResolvedSecret() != "s3cret" {
		t.Fatalf("secret not readable: %q", loaded.Webhooks[0].ResolvedSecret())
	}
	// Distinct non-ASCII names must not collide on one secret file.
	second := `{"channels":[{"name":"飞书 安全群","type":"feishu","url":"http://127.0.0.1:9913/hook/tok","secret":"a","enabled":true},` +
		`{"name":"飞书-审计群","type":"feishu","url":"http://127.0.0.1:9914/hook/tok2","secret":"b","enabled":true}]}`
	if rec := webhookSettingsCall(t, api, http.MethodPut, "/api/v1/settings/webhooks", second); rec.Code != http.StatusOK {
		t.Fatalf("second PUT status=%d body=%s", rec.Code, rec.Body.String())
	}
	reloaded, err := config.LoadFromFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.Webhooks) != 2 || reloaded.Webhooks[0].SecretFile == reloaded.Webhooks[1].SecretFile {
		t.Fatalf("secret files collided: %+v", reloaded.Webhooks)
	}
	if reloaded.Webhooks[1].ResolvedSecret() != "b" {
		t.Fatalf("second secret = %q", reloaded.Webhooks[1].ResolvedSecret())
	}
}

func readFileOrEmpty(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

// A managed secret file must not be world-readable on POSIX.
func TestWebhookSecretFileIsPrivate(t *testing.T) {
	t.Setenv("DEFENSECLAW_WEBHOOK_ALLOW_LOCALHOST", "1")
	if os.PathSeparator == '\\' {
		t.Skip("POSIX permission bits do not apply on Windows")
	}
	api, _ := testSystemSettingsAPI(t)
	body := `{"channels":[{"name":"perm","type":"feishu","url":"http://127.0.0.1:9/hook","secret":"s3cret","enabled":true}]}`
	if rec := webhookSettingsCall(t, api, http.MethodPut, "/api/v1/settings/webhooks", body); rec.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", rec.Code, rec.Body.String())
	}
	info, err := os.Stat(filepath.Join(api.runtimeConfigSnapshot().DataDir, "secrets", "webhook-perm.key"))
	if err != nil {
		t.Fatalf("stat secret file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("secret file mode = %o, want 600", perm)
	}
}

// A drift event's Details string is a JSON delta array. The audit redactor
// cannot classify it, so it collapses the whole thing into a
// `<redacted len=N sha=...>` placeholder, and Feishu's markdown parser then
// eats the angle-bracket placeholder as an unknown tag — the operator ends up
// reading a bare "len=86 sha=" with no idea what changed. The structured drift
// summary must render instead.
func TestFeishuCardRendersStructuredDriftSummary(t *testing.T) {
	event := audit.Event{
		ID:        "evt-drift",
		Timestamp: time.Date(2026, 12, 12, 14, 36, 51, 0, time.UTC),
		Action:    "drift",
		Target:    `E:\project\competition\AgentScan-Tool\task\AgentRange-player-full\docker-compose.yml`,
		Actor:     "defenseclaw-rescan",
		Details:   "<redacted len=86 sha=abc12345> len=86 sha=",
		Severity:  "HIGH",
		Structured: map[string]any{
			"drift_total": 3,
			"drift_changes": []map[string]any{
				{"type": "config_mutation", "count": 1},
				{"type": "new_finding", "count": 2},
			},
		},
	}
	payload, err := formatFeishuPayload(event, "", 1)
	if err != nil {
		t.Fatalf("formatFeishuPayload: %v", err)
	}
	body := string(payload)
	for _, want := range []string{"配置文件被改动 ×1", "新发现风险 ×2", "配置漂移", "完整性重扫", "高 (HIGH)"} {
		if !strings.Contains(body, want) {
			t.Fatalf("card missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, "len=86") {
		t.Fatalf("card must not show the redaction placeholder: %s", body)
	}
}

// A JSON round-trip turns []map[string]any into []any; the renderer must still
// find the counts instead of silently falling back to the raw Details string.
func TestFeishuDriftSummarySurvivesJSONRoundTrip(t *testing.T) {
	original := audit.Event{
		Action:   "drift",
		Severity: "MEDIUM",
		Details:  "fallback-details",
		Structured: map[string]any{
			"drift_changes": []map[string]any{{"type": "content_change", "count": 4}},
		},
	}
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded audit.Event
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	lines := feishuDriftDetailLines(decoded)
	if len(lines) != 1 || lines[0] != "内容被改动 ×4" {
		t.Fatalf("drift lines = %#v, want [内容被改动 ×4]", lines)
	}
}

// Non-drift events keep their raw Details, but a redaction placeholder must not
// reach Feishu with angle brackets that its markdown parser will swallow.
func TestFeishuCardKeepsPlaceholderReadable(t *testing.T) {
	event := audit.Event{
		Action:   "guardrail-block",
		Target:   "anthropic/claude-sonnet",
		Actor:    "defenseclaw-guardrail",
		Details:  "<redacted len=42 sha=deadbeef>",
		Severity: "CRITICAL",
	}
	payload, err := formatFeishuPayload(event, "", 1)
	if err != nil {
		t.Fatalf("formatFeishuPayload: %v", err)
	}
	body := string(payload)
	if strings.Contains(body, "<redacted") {
		t.Fatalf("placeholder must not carry raw angle brackets: %s", body)
	}
	if !strings.Contains(body, "‹redacted len=42 sha=deadbeef›") {
		t.Fatalf("placeholder should survive in guillemets: %s", body)
	}
}
