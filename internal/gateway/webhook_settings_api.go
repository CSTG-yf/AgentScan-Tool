// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/google/uuid"
)

// Alert-channel (webhook) settings surface used by TraceBastion Desktop.
//
// The existing NotificationSettings endpoint is a fixed boolean struct, so the
// channel list gets its own endpoints rather than a new key inside
// /settings/notifications. Three properties matter here:
//
//   - The URL carries the Feishu/Lark bot token, so it is a credential: the list
//     never returns it in clear, only a masked form. The signing secret never
//     leaves the process at all (write-only) and is stored in a protected file
//     via secret_file instead of config.yaml.
//   - The list is written with config.ReplaceYAMLValue, because the dotted-path
//     patcher used by the scalar settings would fmt.Sprint a []map and corrupt
//     the YAML.
//   - Saving triggers the same config reload path as every other desktop
//     setting; webhooksChanged() hot-swaps the dispatcher, so no restart is
//     needed.

const (
	webhookSettingsMaxChannels    = 50
	webhookSettingsDefaultCool    = 300
	webhookSettingsDefaultTimeout = 10
	webhookSettingsSecretDirName  = "secrets"
)

var webhookSupportedTypes = []string{"feishu", "generic", "slack", "pagerduty", "webex"}

var webhookSeverityOptions = []string{"", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

// webhookEventOption is the event-category filter vocabulary the dispatcher
// actually understands (see categorizeAction). Only categories that a live
// code path emits are offered: block/guardrail/hook fire today, the rest are
// kept for forward compatibility but documented as such in the desktop UI.
var webhookEventOptions = []struct {
	Value string
	Label string
}{
	{"block", "阻断 / 预阻断"},
	{"guardrail", "LLM 护栏"},
	{"hook", "Hook 篡改后恢复"},
	{"drift", "配置漂移 / 重扫"},
	{"health", "网关健康"},
	{"scan", "扫描完成"},
}

type webhookEventOptionView struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

type webhookChannelView struct {
	Name            string   `json:"name"`
	Type            string   `json:"type"`
	URLMasked       string   `json:"urlMasked"`
	URLHost         string   `json:"urlHost"`
	HasSecret       bool     `json:"hasSecret"`
	SecretSource    string   `json:"secretSource"`
	SecretEnv       string   `json:"secretEnv,omitempty"`
	RoomID          string   `json:"roomId,omitempty"`
	MinSeverity     string   `json:"minSeverity"`
	Events          []string `json:"events"`
	CooldownSeconds int      `json:"cooldownSeconds"`
	TimeoutSeconds  int      `json:"timeoutSeconds"`
	Enabled         bool     `json:"enabled"`
}

type webhookSettingsResponse struct {
	Channels               []webhookChannelView     `json:"channels"`
	SupportedTypes         []string                 `json:"supportedTypes"`
	SeverityOptions        []string                 `json:"severityOptions"`
	EventOptions           []webhookEventOptionView `json:"eventOptions"`
	MaxChannels            int                      `json:"maxChannels"`
	DefaultCooldownSeconds int                      `json:"defaultCooldownSeconds"`
	DefaultTimeoutSeconds  int                      `json:"defaultTimeoutSeconds"`
	SecretsDir             string                   `json:"secretsDir"`
	ReloadIsHot            bool                     `json:"reloadIsHot"`
}

type webhookChannelInput struct {
	Name            string   `json:"name"`
	Type            string   `json:"type"`
	URL             string   `json:"url"`
	Secret          *string  `json:"secret"`
	RoomID          string   `json:"roomId"`
	MinSeverity     string   `json:"minSeverity"`
	Events          []string `json:"events"`
	CooldownSeconds *int     `json:"cooldownSeconds"`
	TimeoutSeconds  int      `json:"timeoutSeconds"`
	Enabled         *bool    `json:"enabled"`
}

type webhookSettingsRequest struct {
	Channels []webhookChannelInput `json:"channels"`
}

type webhookTestResult struct {
	OK          bool   `json:"ok"`
	ChannelType string `json:"channelType"`
	URLMasked   string `json:"urlMasked"`
	HTTPStatus  int    `json:"httpStatus"`
	Code        *int   `json:"code,omitempty"`
	Message     string `json:"message"`
	Retryable   bool   `json:"retryable"`
	LatencyMs   int64  `json:"latencyMs"`
	TestedAt    string `json:"testedAt"`
}

// ---------------------------------------------------------------------------
// Read side
// ---------------------------------------------------------------------------

func webhookMaskURL(raw string) (masked, host string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "***", ""
	}
	return u.Scheme + "://" + u.Host + "/***", u.Host
}

func webhookSecretSource(c config.WebhookConfig) (source string, has bool) {
	if c.SecretEnv != "" {
		if os.Getenv(c.SecretEnv) != "" {
			return "env", true
		}
	}
	if c.SecretFile != "" {
		if info, err := os.Stat(c.SecretFile); err == nil && info.Size() > 0 {
			return "file", true
		}
	}
	return "none", false
}

func webhookEffectiveCooldown(c config.WebhookConfig) int {
	if c.CooldownSeconds == nil {
		return webhookSettingsDefaultCool
	}
	return *c.CooldownSeconds
}

func webhookEffectiveTimeout(c config.WebhookConfig) int {
	if c.TimeoutSeconds <= 0 {
		return webhookSettingsDefaultTimeout
	}
	return c.TimeoutSeconds
}

func webhookSecretsDir(cfg *config.Config) string {
	if cfg != nil && strings.TrimSpace(cfg.DataDir) != "" {
		return filepath.Join(cfg.DataDir, webhookSettingsSecretDirName)
	}
	return filepath.Join(filepath.Dir(configFilePathForSnapshot(cfg)), webhookSettingsSecretDirName)
}

func webhookSettingsFromConfig(cfg *config.Config) webhookSettingsResponse {
	channels := make([]webhookChannelView, 0, len(cfg.Webhooks))
	for _, c := range cfg.Webhooks {
		masked, host := webhookMaskURL(c.URL)
		source, has := webhookSecretSource(c)
		events := append([]string{}, c.Events...)
		if events == nil {
			events = []string{}
		}
		channels = append(channels, webhookChannelView{
			Name:            c.Name,
			Type:            strings.ToLower(c.Type),
			URLMasked:       masked,
			URLHost:         host,
			HasSecret:       has,
			SecretSource:    source,
			SecretEnv:       c.SecretEnv,
			RoomID:          c.RoomID,
			MinSeverity:     strings.ToUpper(c.MinSeverity),
			Events:          events,
			CooldownSeconds: webhookEffectiveCooldown(c),
			TimeoutSeconds:  webhookEffectiveTimeout(c),
			Enabled:         c.Enabled,
		})
	}
	options := make([]webhookEventOptionView, 0, len(webhookEventOptions))
	for _, option := range webhookEventOptions {
		options = append(options, webhookEventOptionView{Value: option.Value, Label: option.Label})
	}
	return webhookSettingsResponse{
		Channels:               channels,
		SupportedTypes:         append([]string{}, webhookSupportedTypes...),
		SeverityOptions:        append([]string{}, webhookSeverityOptions...),
		EventOptions:           options,
		MaxChannels:            webhookSettingsMaxChannels,
		DefaultCooldownSeconds: webhookSettingsDefaultCool,
		DefaultTimeoutSeconds:  webhookSettingsDefaultTimeout,
		SecretsDir:             webhookSecretsDir(cfg),
		// webhooksChanged() rebuilds the dispatcher on reload, so saving takes
		// effect immediately.
		ReloadIsHot: true,
	}
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

func (a *APIServer) handleWebhookSettings(w http.ResponseWriter, r *http.Request) {
	current := a.runtimeConfigSnapshot()
	if current == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "config not available"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		a.writeJSON(w, http.StatusOK, webhookSettingsFromConfig(current))
	case http.MethodPut:
		a.applyWebhookSettings(w, r, current)
	default:
		a.writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (a *APIServer) applyWebhookSettings(w http.ResponseWriter, r *http.Request, current *config.Config) {
	if status, authErr := guardrailConfigPatchAuthorization(r, current); authErr != "" {
		a.writeJSON(w, status, map[string]string{"error": authErr})
		return
	}
	var request webhookSettingsRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid settings JSON: " + err.Error()})
		return
	}

	a.configWriteMu.Lock()
	defer a.configWriteMu.Unlock()
	if latest := a.runtimeConfigSnapshot(); latest != nil {
		current = latest
	}

	channels, pendingSecrets, staleSecrets, err := a.buildWebhookChannels(current, request.Channels)
	if err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	configPath := configFilePathForSnapshot(current)
	original, err := captureConfigFileState(configPath)
	if err != nil {
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	// Write secrets before touching config.yaml: a config that points at a
	// missing secret file is a silent "alerts rejected with 19021" trap.
	for path, value := range pendingSecrets {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("创建密钥目录失败：%v", err)})
			return
		}
		if err := atomicWritePrivateFile(path, []byte(value+"\n")); err != nil {
			a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("写入签名密钥失败：%v", err)})
			return
		}
	}

	if err := config.ReplaceYAMLValue(configPath, "webhooks", channels); err != nil {
		a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("写入配置失败：%v", err)})
		return
	}
	candidate, err := config.LoadFromFile(configPath)
	if err != nil {
		_ = restoreConfigFileState(configPath, original)
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "settings produced invalid configuration: " + err.Error()})
		return
	}

	diff := diffConfigs(current, candidate)
	live := false
	if a.configReloader != nil {
		if err := a.configReloader(r.Context(), "desktop_webhooks_settings"); err != nil {
			rollbackErr := restoreConfigFileState(configPath, original)
			if rollbackErr == nil {
				rollbackErr = a.configReloader(r.Context(), "desktop_webhooks_settings_rollback")
			}
			if rollbackErr != nil {
				err = fmt.Errorf("%w; rollback failed: %v", err, rollbackErr)
			}
			a.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		live = len(diff.RestartRequired) == 0
	} else {
		a.cfgMu.Lock()
		a.scannerCfg = cloneConfig(candidate)
		a.cfgMu.Unlock()
		if len(diff.Changed) > 0 {
			diff.RestartRequired = sortedUniqueStrings(append(diff.RestartRequired, diff.Changed...))
		}
	}

	// Best-effort cleanup of secret files whose channel no longer exists (or
	// whose secret the operator cleared). Only files we own under the secrets
	// directory are ever removed.
	for _, path := range staleSecrets {
		_ = os.Remove(path)
	}

	if a.logger != nil {
		_ = a.logger.LogActionCtx(r.Context(), string(audit.ActionConfigUpdate), configPath,
			"desktop alert channels updated count="+fmt.Sprintf("%d", len(channels))+
				" changed="+strings.Join(diff.Changed, ","))
	}
	a.writeJSON(w, http.StatusOK, map[string]any{
		"settings":        webhookSettingsFromConfig(candidate),
		"changed":         diff.Changed,
		"restartRequired": diff.RestartRequired,
		"live":            live,
	})
}

// buildWebhookChannels validates the inbound list and returns the config
// entries to persist plus the secret files to write and the ones to remove.
func (a *APIServer) buildWebhookChannels(current *config.Config, inputs []webhookChannelInput) ([]config.WebhookConfig, map[string]string, []string, error) {
	if len(inputs) > webhookSettingsMaxChannels {
		return nil, nil, nil, fmt.Errorf("告警通道最多 %d 个", webhookSettingsMaxChannels)
	}
	existing := make(map[string]config.WebhookConfig, len(current.Webhooks))
	for _, c := range current.Webhooks {
		existing[c.Name] = c
	}
	secretsDir := webhookSecretsDir(current)

	channels := make([]config.WebhookConfig, 0, len(inputs))
	pendingSecrets := map[string]string{}
	keepSecrets := map[string]bool{}
	seen := map[string]bool{}
	allowedTypes := map[string]bool{}
	for _, t := range webhookSupportedTypes {
		allowedTypes[t] = true
	}
	allowedEvents := map[string]bool{}
	for _, option := range webhookEventOptions {
		allowedEvents[option.Value] = true
	}

	for index, in := range inputs {
		name := strings.TrimSpace(in.Name)
		if name == "" {
			return nil, nil, nil, fmt.Errorf("第 %d 个通道缺少名称", index+1)
		}
		if !validWebhookChannelName(name) {
			return nil, nil, nil, fmt.Errorf("通道名称「%s」不合法：不能为空、不能超过 64 个字符、不能包含控制字符", name)
		}
		if seen[name] {
			return nil, nil, nil, fmt.Errorf("通道名称 %q 重复", name)
		}
		seen[name] = true

		channelType := strings.ToLower(strings.TrimSpace(in.Type))
		if channelType == "" {
			channelType = "feishu"
		}
		if !allowedTypes[channelType] {
			return nil, nil, nil, fmt.Errorf("通道 %q 的类型 %q 不支持", name, in.Type)
		}

		rawURL := strings.TrimSpace(in.URL)
		if rawURL == "" {
			// Editing an existing channel: leaving the address blank means "keep
			// the stored one". The list only ever returns a masked URL, so the
			// desktop cannot echo the original back.
			if prior, ok := existing[name]; ok && strings.TrimSpace(prior.URL) != "" {
				rawURL = prior.URL
			} else {
				return nil, nil, nil, fmt.Errorf("通道 %q 缺少 Webhook 地址", name)
			}
		}
		if err := validateWebhookURL(rawURL); err != nil {
			return nil, nil, nil, fmt.Errorf("通道 %q 的地址不合法：%v", name, err)
		}

		minSeverity := strings.ToUpper(strings.TrimSpace(in.MinSeverity))
		if minSeverity != "" && audit.SeverityRank(minSeverity) == 0 {
			return nil, nil, nil, fmt.Errorf("通道 %q 的最低级别 %q 不合法", name, in.MinSeverity)
		}

		events := make([]string, 0, len(in.Events))
		for _, raw := range in.Events {
			value := strings.ToLower(strings.TrimSpace(raw))
			if value == "" {
				continue
			}
			if !allowedEvents[value] {
				return nil, nil, nil, fmt.Errorf("通道 %q 的事件类型 %q 不支持", name, raw)
			}
			events = append(events, value)
		}

		cooldown := webhookSettingsDefaultCool
		if in.CooldownSeconds != nil {
			cooldown = *in.CooldownSeconds
		}
		if cooldown < 0 || cooldown > 86400 {
			return nil, nil, nil, fmt.Errorf("通道 %q 的冷却时间需在 0~86400 秒之间", name)
		}
		timeout := in.TimeoutSeconds
		if timeout <= 0 {
			timeout = webhookSettingsDefaultTimeout
		}
		if timeout > 60 {
			return nil, nil, nil, fmt.Errorf("通道 %q 的超时不能超过 60 秒", name)
		}
		enabled := true
		if in.Enabled != nil {
			enabled = *in.Enabled
		}

		entry := config.WebhookConfig{
			Name:            name,
			URL:             rawURL,
			Type:            channelType,
			RoomID:          strings.TrimSpace(in.RoomID),
			MinSeverity:     minSeverity,
			Events:          events,
			TimeoutSeconds:  timeout,
			CooldownSeconds: &cooldown,
			Enabled:         enabled,
		}
		if prior, ok := existing[name]; ok {
			entry.SecretEnv = prior.SecretEnv
			entry.SecretFile = prior.SecretFile
		}

		secretPath := filepath.Join(secretsDir, "webhook-"+webhookSecretSlug(name)+".key")
		if in.Secret != nil {
			value := strings.TrimSpace(*in.Secret)
			if value == "" {
				// Explicit clear: drop the managed file, keep an operator-owned
				// env var reference untouched (we cannot delete an env var).
				entry.SecretFile = ""
			} else {
				if strings.ContainsAny(value, "\r\n") {
					return nil, nil, nil, fmt.Errorf("通道 %q 的签名密钥不能包含换行", name)
				}
				entry.SecretFile = secretPath
				entry.SecretEnv = ""
				pendingSecrets[secretPath] = value
				keepSecrets[secretPath] = true
			}
		}
		if entry.SecretFile != "" {
			keepSecrets[entry.SecretFile] = true
		}
		channels = append(channels, entry)
	}

	var stale []string
	entries, err := os.ReadDir(secretsDir)
	if err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasPrefix(entry.Name(), "webhook-") || !strings.HasSuffix(entry.Name(), ".key") {
				continue
			}
			full := filepath.Join(secretsDir, entry.Name())
			if !keepSecrets[full] {
				stale = append(stale, full)
			}
		}
	}
	sort.Strings(stale)
	return channels, pendingSecrets, stale, nil
}

// validWebhookChannelName accepts any display name a user would type, including
// Chinese. Only control characters are rejected; the secret file name is derived
// separately (see webhookSecretSlug), so the label never has to be filesystem-safe.
func validWebhookChannelName(name string) bool {
	if name == "" || utf8.RuneCountInString(name) > 64 {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// webhookSecretSlug turns a channel name into a filesystem-safe stem. ASCII names
// keep the readable form so existing installs keep their secret file; anything
// else falls back to a deterministic hash, which keeps the file inside the
// secrets directory and avoids collisions between names that sanitize alike.
func webhookSecretSlug(name string) string {
	slug := strings.ToLower(strings.TrimSpace(name))
	if isWebhookSlugSafe(slug) && len(slug) <= 48 {
		return slug
	}
	sum := sha256.Sum256([]byte(slug))
	return "ch-" + hex.EncodeToString(sum[:8])
}

func isWebhookSlugSafe(slug string) bool {
	if slug == "" || strings.TrimLeft(slug, ".") == "" {
		return false
	}
	for _, r := range slug {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Connectivity test
// ---------------------------------------------------------------------------

func (a *APIServer) handleWebhookTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		a.writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	current := a.runtimeConfigSnapshot()
	if current == nil {
		a.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "config not available"})
		return
	}
	if status, authErr := guardrailConfigPatchAuthorization(r, current); authErr != "" {
		a.writeJSON(w, status, map[string]string{"error": authErr})
		return
	}

	var in webhookChannelInput
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&in); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid test JSON: " + err.Error()})
		return
	}

	channelType := strings.ToLower(strings.TrimSpace(in.Type))
	if channelType == "" {
		channelType = "feishu"
	}
	secret := ""
	roomID := strings.TrimSpace(in.RoomID)
	rawURL := strings.TrimSpace(in.URL)
	if rawURL == "" {
		// No URL in the form: fall back to the saved channel selected by name so
		// "tests what is actually configured" works from the list row.
		saved := findWebhookChannel(current, strings.TrimSpace(in.Name))
		if saved == nil {
			a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请先填写 Webhook 地址，或选择一个已保存的通道"})
			return
		}
		rawURL = saved.URL
		if channelType == "" {
			channelType = strings.ToLower(saved.Type)
		}
		secret = saved.ResolvedSecret()
		if roomID == "" {
			roomID = saved.RoomID
		}
	}
	if in.Secret != nil && strings.TrimSpace(*in.Secret) != "" {
		secret = strings.TrimSpace(*in.Secret)
	}
	if err := validateWebhookURL(rawURL); err != nil {
		a.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Webhook 地址不合法：" + err.Error()})
		return
	}

	ep := &webhookEndpoint{
		url:         rawURL,
		channelType: channelType,
		secret:      secret,
		roomID:      roomID,
		timeout:     15 * time.Second,
	}
	event := audit.Event{
		ID:        uuid.New().String(),
		Timestamp: time.Now().UTC(),
		Action:    "webhook-test",
		Target:    "desktop-connectivity-test",
		Actor:     "defenseclaw-gateway",
		Severity:  "HIGH",
		Details:   "TraceBastion 告警通道连通性测试：这条消息由桌面端「测试」按钮触发，收到即表示通道可用。",
	}
	result := a.deliverWebhookTest(ep, event)
	masked, _ := webhookMaskURL(rawURL)
	result.URLMasked = masked
	a.writeJSON(w, http.StatusOK, result)
}

func findWebhookChannel(cfg *config.Config, name string) *config.WebhookConfig {
	if name == "" {
		return nil
	}
	for i := range cfg.Webhooks {
		if cfg.Webhooks[i].Name == name {
			return &cfg.Webhooks[i]
		}
	}
	return nil
}

// deliverWebhookTest performs exactly one delivery attempt — no retry, no
// cooldown, no circuit breaker — and reports the channel-level verdict so the
// UI can distinguish "HTTP 200 but Feishu said 19021" from a real success.
func (a *APIServer) deliverWebhookTest(ep *webhookEndpoint, event audit.Event) webhookTestResult {
	result := webhookTestResult{ChannelType: ep.channelType, TestedAt: time.Now().UTC().Format(time.RFC3339)}

	payload, err := buildWebhookPayload(ep, event)
	if err != nil {
		result.Message = "无法生成消息体：" + err.Error()
		return result
	}

	allowLoopback := os.Getenv("DEFENSECLAW_WEBHOOK_ALLOW_LOCALHOST") == "1"
	client := newWebhookHTTPClient(allowLoopback, log.New(os.Stderr, "[webhook-test] ", 0))

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), ep.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.url, bytes.NewReader(payload))
	if err != nil {
		result.Message = "构造请求失败：" + err.Error()
		return result
	}
	req.Header.Set("Content-Type", "application/json")
	// setAuthHeaders does not read receiver state; reuse the production path so
	// the test signs exactly like a live delivery.
	(&WebhookDispatcher{}).setAuthHeaders(req, ep, payload)

	resp, err := client.Do(req)
	result.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		result.Message = "无法连接通道：" + err.Error()
		return result
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	result.HTTPStatus = resp.StatusCode

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		result.Message = fmt.Sprintf("通道返回 HTTP %d", resp.StatusCode)
		result.Retryable = isRetryable(resp.StatusCode)
		return result
	}
	if code, _, found := feishuBodyCode(body); ep.channelType == "feishu" && found {
		result.Code = &code
	}
	ok, retryable, detail := channelResponseResult(ep.channelType, body)
	result.OK = ok
	result.Retryable = retryable
	if ok {
		result.Message = "投递成功"
		return result
	}
	result.Message = "通道拒绝了消息：" + detail
	return result
}
