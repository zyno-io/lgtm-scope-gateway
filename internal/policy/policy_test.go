package policy

import (
	"testing"

	"github.com/zyno-io/lgtm-scope-gateway/internal/config"
)

func TestResolverCombinesGlobalAndScopeMatchers(t *testing.T) {
	cfg := &config.Config{
		Globals: config.PolicyConfig{Matchers: []config.MatcherConfig{
			{Label: "cluster", Operator: "=", Value: "customer-cluster"},
		}},
		Principals: map[string]string{"alice@example.com": "acme"},
		Scopes: map[string]config.PolicyConfig{
			"acme": {Matchers: []config.MatcherConfig{
				{Label: "namespace", Operator: "=~", Value: "c-acme.*"},
			}},
		},
	}
	resolver, err := NewResolver(cfg)
	if err != nil {
		t.Fatal(err)
	}
	resolved, ok := resolver.Resolve("alice@example.com")
	if !ok {
		t.Fatal("known principal was not resolved")
	}
	if resolved.Name != "acme" || len(resolved.Matchers) != 2 {
		t.Fatalf("resolved = %#v, want acme with two matchers", resolved)
	}
	if _, ok := resolver.Resolve("unknown@example.com"); ok {
		t.Fatal("unknown principal unexpectedly resolved")
	}
}
