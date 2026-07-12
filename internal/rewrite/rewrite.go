package rewrite

import (
	"fmt"
	"strings"

	logql "github.com/grafana/loki/v3/pkg/logql/syntax"
	"github.com/prometheus/prometheus/model/labels"
	promql "github.com/prometheus/prometheus/promql/parser"
)

func PromQL(query string, enforced []*labels.Matcher) (string, error) {
	parser := promql.NewParser(promql.Options{})
	expr, err := parser.ParseExpr(query)
	if err != nil {
		return "", fmt.Errorf("parse PromQL: %w", err)
	}
	promql.Inspect(expr, func(node promql.Node, _ []promql.Node) error {
		selector, ok := node.(*promql.VectorSelector)
		if !ok {
			return nil
		}
		selector.LabelMatchers = append(selector.LabelMatchers, cloneMatchers(enforced)...)
		return nil
	})
	// Selector-free expressions cannot read series and Grafana uses them for
	// datasource health checks, so they are safe to forward unchanged.
	return expr.String(), nil
}

func PromSelector(selector string, enforced []*labels.Matcher) (string, error) {
	parser := promql.NewParser(promql.Options{})
	matchers, err := parser.ParseMetricSelector(selector)
	if err != nil {
		return "", fmt.Errorf("parse Prometheus selector: %w", err)
	}
	matchers = append(matchers, cloneMatchers(enforced)...)
	return matcherString(matchers), nil
}

func Loki(query string, enforced []*labels.Matcher) (string, error) {
	expr, err := logql.ParseExpr(query)
	if err != nil {
		return "", fmt.Errorf("parse LogQL: %w", err)
	}
	expr.Walk(func(node logql.Expr) bool {
		selector, ok := node.(*logql.MatchersExpr)
		if ok {
			selector.AppendMatchers(cloneMatchers(enforced))
		}
		return true
	})
	// Selector-free expressions cannot read streams and Grafana uses them for
	// datasource health checks, so they are safe to forward unchanged.
	return expr.String(), nil
}

func Selector(enforced []*labels.Matcher) string {
	return matcherString(cloneMatchers(enforced))
}

func matcherString(matchers []*labels.Matcher) string {
	var result strings.Builder
	result.WriteByte('{')
	for i, matcher := range matchers {
		if i != 0 {
			result.WriteByte(',')
		}
		result.WriteString(matcher.String())
	}
	result.WriteByte('}')
	return result.String()
}

func cloneMatchers(values []*labels.Matcher) []*labels.Matcher {
	result := make([]*labels.Matcher, 0, len(values))
	for _, value := range values {
		copy := *value
		result = append(result, &copy)
	}
	return result
}
