package rewrite

import (
	"testing"

	logql "github.com/grafana/loki/v3/pkg/logql/syntax"
	"github.com/prometheus/prometheus/model/labels"
	promql "github.com/prometheus/prometheus/promql/parser"
)

func TestPromQLAddsMatchersToEverySelector(t *testing.T) {
	original := "sum(rate(http_requests_total{namespace=~\".*\"}[5m])) / sum(up)"
	rewritten, err := PromQL(original, enforcedMatchers(t))
	if err != nil {
		t.Fatal(err)
	}
	parser := promql.NewParser(promql.Options{})
	expr, err := parser.ParseExpr(rewritten)
	if err != nil {
		t.Fatalf("rewritten query does not parse: %v", err)
	}
	selectors := promql.ExtractSelectors(expr)
	if len(selectors) != 2 {
		t.Fatalf("selector count = %d, want 2", len(selectors))
	}
	for _, selector := range selectors {
		assertContainsMatcher(t, selector, "cluster", "customer-cluster")
		assertContainsMatcher(t, selector, "namespace", "^(?:c-acme|c-acme-nonprod)$")
	}
}

func TestPromQLAllowsSelectorlessExpressions(t *testing.T) {
	rewritten, err := PromQL("vector(1)", enforcedMatchers(t))
	if err != nil {
		t.Fatal(err)
	}
	if rewritten != "vector(1)" {
		t.Fatalf("rewritten query = %q, want vector(1)", rewritten)
	}
}

func TestPromSelectorPreservesExistingMatchers(t *testing.T) {
	rewritten, err := PromSelector("http_requests_total{method=\"GET\"}", enforcedMatchers(t))
	if err != nil {
		t.Fatal(err)
	}
	parser := promql.NewParser(promql.Options{})
	matchers, err := parser.ParseMetricSelector(rewritten)
	if err != nil {
		t.Fatal(err)
	}
	assertContainsMatcher(t, matchers, "method", "GET")
	assertContainsMatcher(t, matchers, "cluster", "customer-cluster")
}

func TestLokiAddsMatchersToEverySelector(t *testing.T) {
	original := "sum(count_over_time({app=\"api\"}[5m])) + sum(count_over_time({app=\"worker\"}[5m]))"
	rewritten, err := Loki(original, enforcedMatchers(t))
	if err != nil {
		t.Fatal(err)
	}
	expr, err := logql.ParseExpr(rewritten)
	if err != nil {
		t.Fatalf("rewritten query does not parse: %v", err)
	}
	selectors := 0
	expr.Walk(func(node logql.Expr) bool {
		matcherExpr, ok := node.(*logql.MatchersExpr)
		if ok {
			selectors++
			assertContainsMatcher(t, matcherExpr.Matchers(), "cluster", "customer-cluster")
			assertContainsMatcher(t, matcherExpr.Matchers(), "namespace", "^(?:c-acme|c-acme-nonprod)$")
		}
		return true
	})
	if selectors != 2 {
		t.Fatalf("selector count = %d, want 2", selectors)
	}
}

func TestLokiAllowsSelectorlessExpressions(t *testing.T) {
	rewritten, err := Loki("vector(1)", enforcedMatchers(t))
	if err != nil {
		t.Fatal(err)
	}
	expr, err := logql.ParseExpr(rewritten)
	if err != nil {
		t.Fatalf("rewritten query does not parse: %v", err)
	}
	selectors := 0
	expr.Walk(func(node logql.Expr) bool {
		if _, ok := node.(*logql.MatchersExpr); ok {
			selectors++
		}
		return true
	})
	if selectors != 0 {
		t.Fatalf("selectorless query gained %d selectors", selectors)
	}
}

func enforcedMatchers(t *testing.T) []*labels.Matcher {
	t.Helper()
	cluster, err := labels.NewMatcher(labels.MatchEqual, "cluster", "customer-cluster")
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := labels.NewMatcher(labels.MatchRegexp, "namespace", "^(?:c-acme|c-acme-nonprod)$")
	if err != nil {
		t.Fatal(err)
	}
	return []*labels.Matcher{cluster, namespace}
}

func assertContainsMatcher(t *testing.T, matchers []*labels.Matcher, name, value string) {
	t.Helper()
	for _, matcher := range matchers {
		if matcher.Name == name && matcher.Value == value {
			return
		}
	}
	t.Fatalf("matchers %v do not contain %s=%q", matchers, name, value)
}
