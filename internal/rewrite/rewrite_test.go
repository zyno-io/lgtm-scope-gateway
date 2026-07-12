package rewrite

import (
	"strings"
	"testing"

	logql "github.com/grafana/loki/v3/pkg/logql/syntax"
	"github.com/prometheus/prometheus/model/labels"
	promql "github.com/prometheus/prometheus/promql/parser"
)

func TestPromQLAddsMatchersToEverySelector(t *testing.T) {
	original := "sum(rate(http_requests_total{namespace=~\".*\"}[5m])) / sum(up)"
	rewritten, err := PromQL(original, enforcedSelectors(t))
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
	rewritten, err := PromQL("vector(1)", enforcedSelectors(t))
	if err != nil {
		t.Fatal(err)
	}
	if rewritten != "vector(1)" {
		t.Fatalf("rewritten query = %q, want vector(1)", rewritten)
	}
}

func TestPromSelectorPreservesExistingMatchers(t *testing.T) {
	rewritten, err := PromSelector("http_requests_total{method=\"GET\"}", enforcedSelectors(t))
	if err != nil {
		t.Fatal(err)
	}
	parser := promql.NewParser(promql.Options{})
	if len(rewritten) != 1 {
		t.Fatalf("rewritten selector count = %d, want 1", len(rewritten))
	}
	matchers, err := parser.ParseMetricSelector(rewritten[0])
	if err != nil {
		t.Fatal(err)
	}
	assertContainsMatcher(t, matchers, "method", "GET")
	assertContainsMatcher(t, matchers, "cluster", "customer-cluster")
}

func TestLokiAddsMatchersToEverySelector(t *testing.T) {
	original := "sum(count_over_time({app=\"api\"}[5m])) + sum(count_over_time({app=\"worker\"}[5m]))"
	rewritten, err := Loki(original, enforcedSelectors(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(rewritten) != 1 {
		t.Fatalf("rewritten query count = %d, want 1", len(rewritten))
	}
	expr, err := logql.ParseExpr(rewritten[0])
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
	rewritten, err := Loki("vector(1)", enforcedSelectors(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(rewritten) != 1 {
		t.Fatalf("rewritten query count = %d, want 1", len(rewritten))
	}
	expr, err := logql.ParseExpr(rewritten[0])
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

func enforcedSelectors(t *testing.T) [][]*labels.Matcher {
	t.Helper()
	cluster, err := labels.NewMatcher(labels.MatchEqual, "cluster", "customer-cluster")
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := labels.NewMatcher(labels.MatchRegexp, "namespace", "^(?:c-acme|c-acme-nonprod)$")
	if err != nil {
		t.Fatal(err)
	}
	return [][]*labels.Matcher{{cluster, namespace}}
}

func TestPromQLORPolicyIsAppliedBelowAggregation(t *testing.T) {
	rewritten, err := PromQL("sum(rate(http_requests_total[5m]))", orSelectors(t))
	if err != nil {
		t.Fatal(err)
	}
	parser := promql.NewParser(promql.Options{})
	expr, err := parser.ParseExpr(rewritten)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := expr.(*promql.AggregateExpr); !ok {
		t.Fatalf("rewritten root = %T, want aggregate", expr)
	}
	selectors := promql.ExtractSelectors(expr)
	if len(selectors) != 2 {
		t.Fatalf("selector count = %d, want 2", len(selectors))
	}
	assertContainsMatcher(t, selectors[0], "cluster", "customer-cluster")
	assertContainsMatcher(t, selectors[0], "namespace", "^c-acme(?:-staging)?$")
	assertContainsMatcher(t, selectors[1], "service_name", "scribe")
	assertContainsMatcher(t, selectors[1], "appId", "^com[.]example[.]app(?:-staging)?$")
}

func TestPromQLORPolicySupportsCommonExpressionShapes(t *testing.T) {
	tests := []struct {
		name      string
		query     string
		selectors int
	}{
		{name: "binary", query: "sum(up) / sum(process_start_time_seconds)", selectors: 4},
		{name: "histogram", query: "histogram_quantile(0.99, sum by (le) (rate(request_duration_seconds_bucket[5m])))", selectors: 2},
		{name: "label replace", query: "label_replace(up, \"host\", \"$1\", \"instance\", \"(.*):.*\")", selectors: 2},
		{name: "subquery", query: "max_over_time(sum by (job) (up)[10m:1m])", selectors: 2},
		{name: "selectorless", query: "vector(1)", selectors: 0},
	}
	parser := promql.NewParser(promql.Options{})
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rewritten, err := PromQL(test.query, orSelectors(t))
			if err != nil {
				t.Fatal(err)
			}
			expr, err := parser.ParseExpr(rewritten)
			if err != nil {
				t.Fatalf("rewritten query does not parse: %v", err)
			}
			if selectors := len(promql.ExtractSelectors(expr)); selectors != test.selectors {
				t.Fatalf("selector count = %d, want %d", selectors, test.selectors)
			}
		})
	}
}

func TestPromQLORPolicyRejectsBranchWiseAbsence(t *testing.T) {
	if _, err := PromQL("absent_over_time(up[5m])", orSelectors(t)); err == nil || !strings.Contains(err.Error(), "unsupported with OR policies") {
		t.Fatalf("PromQL() error = %v, want absence error", err)
	}
}

func TestPromSelectorORPolicyExpandsToMultipleSelectors(t *testing.T) {
	rewritten, err := PromSelector("{method=\"GET\"}", orSelectors(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(rewritten) != 2 {
		t.Fatalf("rewritten selector count = %d, want 2", len(rewritten))
	}
}

func TestLokiLogQueryORPolicyExpandsForFanout(t *testing.T) {
	rewritten, err := Loki("{app=\"api\"} |= \"error\"", orSelectors(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(rewritten) != 2 {
		t.Fatalf("rewritten query count = %d, want 2", len(rewritten))
	}
	for _, query := range rewritten {
		if _, err := logql.ParseExpr(query); err != nil {
			t.Fatalf("rewritten query %q does not parse: %v", query, err)
		}
	}
}

func TestLokiEmptyLogSelectorIsSafelyReplacedByPolicy(t *testing.T) {
	rewritten, err := Loki("  {} |= \"error\"", orSelectors(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(rewritten) != 2 {
		t.Fatalf("rewritten query count = %d, want 2", len(rewritten))
	}
	for _, query := range rewritten {
		if strings.Contains(query, "{}") {
			t.Fatalf("rewritten query retained empty selector: %q", query)
		}
		if _, err := logql.ParseExpr(query); err != nil {
			t.Fatalf("rewritten query %q does not parse: %v", query, err)
		}
	}
}

func TestLokiMetricORPolicyIsAppliedBelowAggregation(t *testing.T) {
	rewritten, err := Loki("sum(count_over_time({app=\"api\"}[5m]))", orSelectors(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(rewritten) != 1 {
		t.Fatalf("rewritten query count = %d, want 1", len(rewritten))
	}
	expr, err := logql.ParseExpr(rewritten[0])
	if err != nil {
		t.Fatal(err)
	}
	selectors := 0
	expr.Walk(func(node logql.Expr) bool {
		if _, ok := node.(*logql.MatchersExpr); ok {
			selectors++
		}
		return true
	})
	if selectors != 2 {
		t.Fatalf("selector count = %d, want 2", selectors)
	}
}

func TestLokiORPolicyKeepsSelectorlessMetricAsOneQuery(t *testing.T) {
	rewritten, err := Loki("vector(1)", orSelectors(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(rewritten) != 1 {
		t.Fatalf("rewritten query count = %d, want 1", len(rewritten))
	}
}

func TestLokiORPolicyRejectsBranchWiseAbsence(t *testing.T) {
	if _, err := Loki("absent_over_time({app=\"api\"}[5m])", orSelectors(t)); err == nil || !strings.Contains(err.Error(), "unsupported with OR policies") {
		t.Fatalf("Loki() error = %v, want absence error", err)
	}
}

func orSelectors(t *testing.T) [][]*labels.Matcher {
	t.Helper()
	return [][]*labels.Matcher{
		{
			labels.MustNewMatcher(labels.MatchEqual, "cluster", "customer-cluster"),
			labels.MustNewMatcher(labels.MatchRegexp, "namespace", "^c-acme(?:-staging)?$"),
		},
		{
			labels.MustNewMatcher(labels.MatchEqual, "service_name", "scribe"),
			labels.MustNewMatcher(labels.MatchRegexp, "appId", "^com[.]example[.]app(?:-staging)?$"),
		},
	}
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
