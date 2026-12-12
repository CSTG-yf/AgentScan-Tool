// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// PatchYAMLFile can only write scalars; handing it a list renders through
// fmt.Sprint and corrupts the file. ReplaceYAMLValue is the list-safe path the
// desktop alert-channel API uses, and it must leave every other key intact.
func TestReplaceYAMLValueReplacesListAndKeepsOtherKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	original := `# operator comment
config_version: 7
data_dir: /var/lib/defenseclaw
webhooks:
  - name: legacy
    url: https://example.invalid/hook
    type: generic
    enabled: true
notifications:
  enabled: true
`
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	cooldown := 90
	next := []WebhookConfig{{
		Name:            "feishu-secops",
		URL:             "https://open.feishu.cn/open-apis/bot/v2/hook/xyz",
		Type:            "feishu",
		SecretFile:      "/var/lib/defenseclaw/secrets/webhook-feishu-secops.key",
		MinSeverity:     "HIGH",
		Events:          []string{"block", "guardrail"},
		TimeoutSeconds:  10,
		CooldownSeconds: &cooldown,
		Enabled:         true,
	}}
	if err := ReplaceYAMLValue(path, "webhooks", next); err != nil {
		t.Fatalf("ReplaceYAMLValue: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("result is not valid YAML: %v\n%s", err, raw)
	}
	if doc["data_dir"] != "/var/lib/defenseclaw" {
		t.Fatalf("unrelated key changed: %v", doc["data_dir"])
	}
	notifications, ok := doc["notifications"].(map[string]any)
	if !ok || notifications["enabled"] != true {
		t.Fatalf("notifications block damaged: %#v", doc["notifications"])
	}
	if !strings.Contains(string(raw), "# operator comment") {
		t.Fatalf("leading comment was dropped:\n%s", raw)
	}

	loaded, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if len(loaded.Webhooks) != 1 || loaded.Webhooks[0].Name != "feishu-secops" {
		t.Fatalf("webhooks not replaced: %+v", loaded.Webhooks)
	}
	if loaded.Webhooks[0].CooldownSeconds == nil || *loaded.Webhooks[0].CooldownSeconds != 90 {
		t.Fatalf("cooldown not round-tripped: %+v", loaded.Webhooks[0])
	}

	// An empty list must clear the block rather than leave the old entries.
	if err := ReplaceYAMLValue(path, "webhooks", []WebhookConfig{}); err != nil {
		t.Fatalf("ReplaceYAMLValue(empty): %v", err)
	}
	cleared, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile after clear: %v", err)
	}
	if len(cleared.Webhooks) != 0 {
		t.Fatalf("webhooks not cleared: %+v", cleared.Webhooks)
	}
}

func TestResolvedSecretPrefersEnvThenFile(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "hook.key")
	if err := os.WriteFile(secretPath, []byte("  from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	fileOnly := WebhookConfig{SecretFile: secretPath}
	if got := fileOnly.ResolvedSecret(); got != "from-file" {
		t.Fatalf("file secret = %q, want from-file", got)
	}

	t.Setenv("TEST_WEBHOOK_SECRET", "from-env")
	envWins := WebhookConfig{SecretEnv: "TEST_WEBHOOK_SECRET", SecretFile: secretPath}
	if got := envWins.ResolvedSecret(); got != "from-env" {
		t.Fatalf("env secret = %q, want from-env", got)
	}

	// An empty env var must fall through to the file so a misconfigured
	// deployment still works when the desktop wrote a secret file.
	t.Setenv("TEST_WEBHOOK_SECRET_EMPTY", "")
	fallback := WebhookConfig{SecretEnv: "TEST_WEBHOOK_SECRET_EMPTY", SecretFile: secretPath}
	if got := fallback.ResolvedSecret(); got != "from-file" {
		t.Fatalf("fallback secret = %q, want from-file", got)
	}

	missing := WebhookConfig{SecretFile: filepath.Join(dir, "nope.key")}
	if got := missing.ResolvedSecret(); got != "" {
		t.Fatalf("missing file secret = %q, want empty", got)
	}
}
