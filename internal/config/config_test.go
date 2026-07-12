package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadValidConfiguration(t *testing.T) {
	t.Setenv("TEST_GATEWAY_TOKEN", testToken)
	cfg, err := loadTestConfig(t, validConfig)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Server.ListenAddress != ":8080" {
		t.Fatalf("ListenAddress = %q, want :8080", cfg.Server.ListenAddress)
	}
	if cfg.Authentication.Token != testToken {
		t.Fatal("authentication token was not loaded from the environment")
	}
	if cfg.Backends.Mimir.URL.Path != "/prometheus" {
		t.Fatalf("Mimir upstream path = %q, want /prometheus", cfg.Backends.Mimir.URL.Path)
	}
}

func TestLoadAllowsEmptyGlobals(t *testing.T) {
	t.Setenv("TEST_GATEWAY_TOKEN", testToken)
	contents := strings.Replace(validConfig, "globals:\n  matchers:\n    - label: cluster\n      operator: \"=\"\n      value: customer-cluster\n", "", 1)
	cfg, err := loadTestConfig(t, contents)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if len(cfg.Globals.Matchers) != 0 {
		t.Fatalf("global matcher count = %d, want 0", len(cfg.Globals.Matchers))
	}
}

func TestLoadRejectsScopeThatRedefinesGlobal(t *testing.T) {
	t.Setenv("TEST_GATEWAY_TOKEN", testToken)
	contents := strings.Replace(validConfig, "      - label: namespace", "      - label: cluster", 1)
	_, err := loadTestConfig(t, contents)
	if err == nil || !strings.Contains(err.Error(), "redefines global matcher") {
		t.Fatalf("Load() error = %v, want global redefinition error", err)
	}
}

func TestLoadRejectsUnknownPrincipalScope(t *testing.T) {
	t.Setenv("TEST_GATEWAY_TOKEN", testToken)
	contents := strings.Replace(validConfig, "alice@example.com: acme", "alice@example.com: missing", 1)
	_, err := loadTestConfig(t, contents)
	if err == nil || !strings.Contains(err.Error(), "unknown scope") {
		t.Fatalf("Load() error = %v, want unknown scope error", err)
	}
}

func TestLoadRequiresAuthenticationSecret(t *testing.T) {
	_ = os.Unsetenv("TEST_GATEWAY_TOKEN")
	_, err := loadTestConfig(t, validConfig)
	if err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Fatalf("Load() error = %v, want empty token error", err)
	}
}

func TestLoadRequiresStrongAuthenticationSecret(t *testing.T) {
	t.Setenv("TEST_GATEWAY_TOKEN", "too-short")
	_, err := loadTestConfig(t, validConfig)
	if err == nil || !strings.Contains(err.Error(), "at least 32 bytes") {
		t.Fatalf("Load() error = %v, want minimum token length error", err)
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	t.Setenv("TEST_GATEWAY_TOKEN", testToken)
	contents := validConfig + "unknown_field: true\n"
	_, err := loadTestConfig(t, contents)
	if err == nil || !strings.Contains(err.Error(), "field unknown_field not found") {
		t.Fatalf("Load() error = %v, want unknown field error", err)
	}
}

func TestLoadRejectsMatchersThatCanMatchMissingLabels(t *testing.T) {
	t.Setenv("TEST_GATEWAY_TOKEN", testToken)
	contents := strings.Replace(validConfig, "^(?:c-acme|c-acme-nonprod)$", ".*", 1)
	_, err := loadTestConfig(t, contents)
	if err == nil || !strings.Contains(err.Error(), "must not match an empty label value") {
		t.Fatalf("Load() error = %v, want empty label matcher error", err)
	}
}

func TestLoadRejectsNegativeEnforcementMatchers(t *testing.T) {
	t.Setenv("TEST_GATEWAY_TOKEN", testToken)
	contents := strings.Replace(validConfig, "operator: \"=~\"", "operator: \"!=\"", 1)
	_, err := loadTestConfig(t, contents)
	if err == nil || !strings.Contains(err.Error(), "only = and =~ are allowed") {
		t.Fatalf("Load() error = %v, want unsupported enforcement operator error", err)
	}
}

func TestLoadRejectsCaseInsensitiveHeaderCollision(t *testing.T) {
	t.Setenv("TEST_GATEWAY_TOKEN", testToken)
	contents := strings.Replace(validConfig, "token_env: TEST_GATEWAY_TOKEN", "token_env: TEST_GATEWAY_TOKEN\n  identity_header: X-Test\n  token_header: x-test", 1)
	_, err := loadTestConfig(t, contents)
	if err == nil || !strings.Contains(err.Error(), "must be different") {
		t.Fatalf("Load() error = %v, want header collision error", err)
	}
}

func TestLoadRejectsUnsafeScopeNames(t *testing.T) {
	t.Setenv("TEST_GATEWAY_TOKEN", testToken)
	contents := strings.ReplaceAll(validConfig, "acme", "acme scope")
	_, err := loadTestConfig(t, contents)
	if err == nil || !strings.Contains(err.Error(), "scope name") {
		t.Fatalf("Load() error = %v, want unsafe scope name error", err)
	}
}

func TestLoadRejectsUnsafeBackendPathPrefixes(t *testing.T) {
	t.Setenv("TEST_GATEWAY_TOKEN", testToken)
	contents := strings.Replace(validConfig, "upstream: http://loki.example", "path_prefix: /loki/../admin\n    upstream: http://loki.example", 1)
	_, err := loadTestConfig(t, contents)
	if err == nil || !strings.Contains(err.Error(), "path_prefix") {
		t.Fatalf("Load() error = %v, want unsafe path prefix error", err)
	}
}

func loadTestConfig(t *testing.T, contents string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

const validConfig = "\n" +
	"authentication:\n" +
	"  token_env: TEST_GATEWAY_TOKEN\n" +
	"backends:\n" +
	"  loki:\n" +
	"    upstream: http://loki.example\n" +
	"  mimir:\n" +
	"    upstream: http://mimir.example/prometheus\n" +
	"globals:\n" +
	"  matchers:\n" +
	"    - label: cluster\n" +
	"      operator: \"=\"\n" +
	"      value: customer-cluster\n" +
	"principals:\n" +
	"  alice@example.com: acme\n" +
	"scopes:\n" +
	"  acme:\n" +
	"    matchers:\n" +
	"      - label: namespace\n" +
	"        operator: \"=~\"\n" +
	"        value: \"^(?:c-acme|c-acme-nonprod)$\"\n"

const testToken = "0123456789abcdef0123456789abcdef"
