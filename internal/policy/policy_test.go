package policy

import (
	"testing"

	"github.com/prometheus/prometheus/model/labels"

	"github.com/zyno-io/lgtm-scope-gateway/internal/config"
)

func TestResolverCombinesGlobalAndScopeMatchers(t *testing.T) {
	cfg := &config.Config{
		Globals:       config.PolicyConfig{CompiledSelectors: [][]*labels.Matcher{{labels.MustNewMatcher(labels.MatchEqual, "region", "us-east")}}},
		Principals:    map[string]string{"alice@example.com": "acme"},
		Organizations: map[string]string{"42": "acme"},
		Scopes: map[string]config.PolicyConfig{
			"acme": {CompiledSelectors: [][]*labels.Matcher{
				{labels.MustNewMatcher(labels.MatchEqual, "cluster", "customer-cluster"), labels.MustNewMatcher(labels.MatchRegexp, "namespace", "c-acme.*")},
				{labels.MustNewMatcher(labels.MatchEqual, "service_name", "scribe"), labels.MustNewMatcher(labels.MatchRegexp, "appId", "com[.]example[.]app.*")},
			}},
		},
	}
	resolver, err := NewResolver(cfg)
	if err != nil {
		t.Fatal(err)
	}
	resolved, ok := resolver.Resolve("alice@example.com", "")
	if !ok {
		t.Fatal("known principal was not resolved")
	}
	if resolved.Name != "acme" || len(resolved.Selectors) != 2 || len(resolved.Selectors[0]) != 3 || len(resolved.Selectors[1]) != 3 {
		t.Fatalf("resolved = %#v, want acme with two three-matcher selectors", resolved)
	}
	if _, ok := resolver.Resolve("unknown@example.com", ""); ok {
		t.Fatal("unknown principal unexpectedly resolved")
	}
	if _, ok := resolver.Resolve("", "42"); !ok {
		t.Fatal("known organization was not resolved without a principal")
	}
}

func TestResolverPrefersOrganizationAndFallsBackToPrincipal(t *testing.T) {
	cfg := &config.Config{
		Principals:    map[string]string{"admin@example.com": "internal"},
		Organizations: map[string]string{"42": "customer"},
		Scopes: map[string]config.PolicyConfig{
			"internal": {CompiledSelectors: [][]*labels.Matcher{{labels.MustNewMatcher(labels.MatchEqual, "cluster", "internal")}}},
			"customer": {CompiledSelectors: [][]*labels.Matcher{{labels.MustNewMatcher(labels.MatchEqual, "cluster", "customer")}}},
		},
	}
	resolver, err := NewResolver(cfg)
	if err != nil {
		t.Fatal(err)
	}
	resolved, ok := resolver.Resolve("admin@example.com", "42")
	if !ok || resolved.Name != "customer" {
		t.Fatalf("mapped organization resolution = %#v, %t; want customer", resolved, ok)
	}
	resolved, ok = resolver.Resolve("admin@example.com", "999")
	if !ok || resolved.Name != "internal" {
		t.Fatalf("principal fallback resolution = %#v, %t; want internal", resolved, ok)
	}
}
