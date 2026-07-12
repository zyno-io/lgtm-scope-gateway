package policy

import (
	"testing"

	"github.com/prometheus/prometheus/model/labels"

	"github.com/zyno-io/lgtm-scope-gateway/internal/config"
)

func TestResolverCombinesGlobalAndScopeMatchers(t *testing.T) {
	cfg := &config.Config{
		Globals:    config.PolicyConfig{CompiledSelectors: [][]*labels.Matcher{{labels.MustNewMatcher(labels.MatchEqual, "region", "us-east")}}},
		Principals: map[string]string{"alice@example.com": "acme"},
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
	resolved, ok := resolver.Resolve("alice@example.com")
	if !ok {
		t.Fatal("known principal was not resolved")
	}
	if resolved.Name != "acme" || len(resolved.Selectors) != 2 || len(resolved.Selectors[0]) != 3 || len(resolved.Selectors[1]) != 3 {
		t.Fatalf("resolved = %#v, want acme with two three-matcher selectors", resolved)
	}
	if _, ok := resolver.Resolve("unknown@example.com"); ok {
		t.Fatal("unknown principal unexpectedly resolved")
	}
}
