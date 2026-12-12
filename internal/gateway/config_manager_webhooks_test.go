// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/watcher"
)

// Regression: the InstallWatcher is constructed once with whatever dispatcher
// existed at startup. Saving the webhook settings replaces the dispatcher and
// closes the old one, so unless the running watcher is re-pointed it keeps
// dispatching into a closed dispatcher, where Dispatch returns immediately.
// The symptom was "I edited a skill file and no alert ever arrived" while the
// log still showed the drift being detected.
func TestSwapWebhooksRepointsRunningWatcher(t *testing.T) {
	w := &watcher.InstallWatcher{}
	s := &Sidecar{}
	s.setInstallWatcher(w)

	// Startup attaches the first dispatcher directly, like runWatcher does.
	first := &WebhookDispatcher{}
	s.webhooks = first
	w.SetWebhookDispatcher(first)

	// A settings save builds a new dispatcher and swaps it in.
	next := &WebhookDispatcher{}
	previous := s.swapWebhooks(next)
	if previous != first {
		t.Fatalf("swap returned %#v, want the previous dispatcher", previous)
	}
	if got := w.WebhookDispatcher(); got != next {
		t.Fatalf("running watcher still points at the old dispatcher: %#v", got)
	}

	// Removing every channel must clear it, not leave the closed one attached.
	s.swapWebhooks(nil)
	if got := w.WebhookDispatcher(); got != nil {
		t.Fatalf("watcher kept a dispatcher after channels were removed: %#v", got)
	}
}

func hasDiffPath(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

// Regression: ClawHome / SandboxHome / NoTLS are resolved in memory (their YAML
// tags are "-"), and the desktop injects its default Gateway.Token at boot, so
// the live config carries all of them while a freshly loaded file does not.
// Comparing them made every desktop settings write fail with "config reload
// requires gateway restart for: gateway" even when only a hot-reloadable block
// such as webhooks changed.
func TestDiffConfigsIgnoresRuntimeOnlyGatewayFields(t *testing.T) {
	t.Setenv("DEFENSECLAW_GATEWAY_TOKEN", "")
	t.Setenv("OPENCLAW_GATEWAY_TOKEN", "")

	base := config.DefaultConfig()
	if base == nil {
		t.Fatal("DefaultConfig returned nil")
	}

	live := *base
	live.Gateway.ClawHome = `\\?\E:\project\competition\AgentScan-Tool\task\AgentRange-player-full`
	live.Gateway.SandboxHome = `C:\ProgramData\DefenseClaw\sandbox`
	live.Gateway.NoTLS = true
	live.Gateway.Token = "desktop-default-token"

	fromFile := *base // LoadFromFile leaves the runtime fields empty and keeps token_env

	diff := diffConfigs(&live, &fromFile)
	if hasDiffPath(diff.RestartRequired, "gateway") {
		t.Fatalf("runtime-only gateway fields forced a restart: %v (changed=%v)", diff.RestartRequired, diff.Changed)
	}

	// A genuinely different effective token must still require a restart.
	otherToken := *base
	otherToken.Gateway.Token = "a-different-token"
	if d := diffConfigs(&fromFile, &otherToken); !hasDiffPath(d.RestartRequired, "gateway.token") {
		t.Fatalf("token change not flagged: %v", d.RestartRequired)
	}

	// A genuine gateway change (a different API port) must still require a restart.
	changedPort := *base
	changedPort.Gateway.APIPort = base.Gateway.APIPort + 1
	portDiff := diffConfigs(&live, &changedPort)
	if !hasDiffPath(portDiff.RestartRequired, "gateway") {
		t.Fatalf("real gateway change did not require a restart: %v", portDiff.RestartRequired)
	}
}

// A webhooks-only change must be classified as hot-reloadable, which is what
// makes the desktop's "保存后立即生效" claim true.
func TestDiffConfigsWebhooksAreHotReloadable(t *testing.T) {
	base := config.DefaultConfig()
	if base == nil {
		t.Fatal("DefaultConfig returned nil")
	}
	next := *base
	cooldown := 120
	next.Webhooks = []config.WebhookConfig{{
		Name:            "feishu-secops",
		URL:             "https://open.feishu.cn/open-apis/bot/v2/hook/x",
		Type:            "feishu",
		MinSeverity:     "HIGH",
		CooldownSeconds: &cooldown,
		Enabled:         true,
	}}
	diff := diffConfigs(base, &next)
	if !hasDiffPath(diff.Changed, "webhooks") {
		t.Fatalf("webhooks change not reported: %v", diff.Changed)
	}
	if hasDiffPath(diff.RestartRequired, "webhooks") {
		t.Fatalf("webhooks must be hot-reloadable: %v", diff.RestartRequired)
	}
}
