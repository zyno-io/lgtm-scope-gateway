package rewrite

import (
	"fmt"
	"strings"

	logql "github.com/grafana/loki/v3/pkg/logql/syntax"
	"github.com/prometheus/prometheus/model/labels"
	promql "github.com/prometheus/prometheus/promql/parser"
)

func PromQL(query string, enforced [][]*labels.Matcher) (string, error) {
	parser := promql.NewParser(promql.Options{})
	expr, err := parser.ParseExpr(query)
	if err != nil {
		return "", fmt.Errorf("parse PromQL: %w", err)
	}
	if len(enforced) == 1 {
		appendPromMatchers(expr, enforced[0])
		return expr.String(), nil
	}
	if len(enforced) == 0 {
		return "", fmt.Errorf("rewrite PromQL: no enforced selectors")
	}

	rewritten, err := rewritePromExpr(expr, enforced)
	if err != nil {
		return "", fmt.Errorf("rewrite PromQL: %w", err)
	}
	result := rewritten.String()
	if _, err := parser.ParseExpr(result); err != nil {
		return "", fmt.Errorf("validate rewritten PromQL: %w", err)
	}
	return result, nil
}

func PromSelector(selector string, enforced [][]*labels.Matcher) ([]string, error) {
	parser := promql.NewParser(promql.Options{})
	matchers, err := parser.ParseMetricSelector(selector)
	if err != nil {
		return nil, fmt.Errorf("parse Prometheus selector: %w", err)
	}
	return combineSelector(matchers, enforced), nil
}

// Loki returns one rewritten query for metric expressions and one query per
// policy branch for log expressions. Multiple log queries must be executed and
// unioned by the caller because LogQL has no set-union operator for log streams.
func Loki(query string, enforced [][]*labels.Matcher) ([]string, error) {
	if suffix, ok := emptyLeadingLogSelectorSuffix(query); ok {
		if len(enforced) == 0 {
			return nil, fmt.Errorf("rewrite LogQL: no enforced selectors")
		}
		result := make([]string, 0, len(enforced))
		for _, branch := range enforced {
			rewritten := matcherString(cloneMatchers(branch)) + suffix
			if _, err := logql.ParseExpr(rewritten); err != nil {
				return nil, fmt.Errorf("parse LogQL after replacing empty selector: %w", err)
			}
			result = append(result, rewritten)
		}
		return result, nil
	}
	expr, err := logql.ParseExpr(query)
	if err != nil {
		return nil, fmt.Errorf("parse LogQL: %w", err)
	}
	if len(enforced) == 0 {
		return nil, fmt.Errorf("rewrite LogQL: no enforced selectors")
	}
	if len(enforced) == 1 {
		appendLokiMatchers(expr, enforced[0])
		return []string{expr.String()}, nil
	}

	sample, isSample := expr.(logql.SampleExpr)
	if !isSample {
		if _, ok := expr.(logql.LogSelectorExpr); !ok {
			return nil, fmt.Errorf("rewrite LogQL: unsupported expression type %T", expr)
		}
		result := make([]string, 0, len(enforced))
		for _, branch := range enforced {
			clone, err := logql.ParseExpr(query)
			if err != nil {
				return nil, fmt.Errorf("clone LogQL: %w", err)
			}
			appendLokiMatchers(clone, branch)
			result = append(result, clone.String())
		}
		return result, nil
	}
	rewritten, err := rewriteLokiSample(sample, enforced)
	if err != nil {
		return nil, fmt.Errorf("rewrite LogQL: %w", err)
	}
	result := rewritten.String()
	if _, err := logql.ParseExpr(result); err != nil {
		return nil, fmt.Errorf("validate rewritten LogQL: %w", err)
	}
	return []string{result}, nil
}

func emptyLeadingLogSelectorSuffix(query string) (string, bool) {
	trimmed := strings.TrimLeft(query, " \t\r\n")
	if !strings.HasPrefix(trimmed, "{") {
		return "", false
	}
	closing := strings.IndexByte(trimmed, '}')
	if closing < 0 || strings.TrimSpace(trimmed[1:closing]) != "" {
		return "", false
	}
	return trimmed[closing+1:], true
}

func Selectors(enforced [][]*labels.Matcher) []string {
	result := make([]string, 0, len(enforced))
	for _, selector := range enforced {
		result = append(result, matcherString(cloneMatchers(selector)))
	}
	return result
}

func rewritePromExpr(expr promql.Expr, enforced [][]*labels.Matcher) (promql.Expr, error) {
	switch value := expr.(type) {
	case *promql.VectorSelector:
		branches := make([]promql.Expr, 0, len(enforced))
		for _, selector := range enforced {
			branches = append(branches, clonePromVector(value, selector))
		}
		return promOr(branches), nil
	case *promql.MatrixSelector:
		return nil, fmt.Errorf("matrix selector outside a function is unsupported with OR policies")
	case *promql.AggregateExpr:
		child, err := rewritePromExpr(value.Expr, enforced)
		if err != nil {
			return nil, err
		}
		var param promql.Expr
		if value.Param != nil {
			param, err = rewritePromExpr(value.Param, enforced)
			if err != nil {
				return nil, err
			}
		}
		return &promql.AggregateExpr{Op: value.Op, Expr: child, Param: param, Grouping: append([]string(nil), value.Grouping...), Without: value.Without}, nil
	case *promql.BinaryExpr:
		lhs, err := rewritePromExpr(value.LHS, enforced)
		if err != nil {
			return nil, err
		}
		rhs, err := rewritePromExpr(value.RHS, enforced)
		if err != nil {
			return nil, err
		}
		return &promql.BinaryExpr{Op: value.Op, LHS: lhs, RHS: rhs, VectorMatching: clonePromVectorMatching(value.VectorMatching), ReturnBool: value.ReturnBool}, nil
	case *promql.Call:
		return rewritePromCall(value, enforced)
	case *promql.SubqueryExpr:
		child, err := rewritePromExpr(value.Expr, enforced)
		if err != nil {
			return nil, err
		}
		return &promql.SubqueryExpr{Expr: child, Range: value.Range, OriginalOffset: value.OriginalOffset, Offset: value.Offset, Timestamp: cloneInt64(value.Timestamp), StartOrEnd: value.StartOrEnd, Step: value.Step}, nil
	case *promql.ParenExpr:
		child, err := rewritePromExpr(value.Expr, enforced)
		if err != nil {
			return nil, err
		}
		return &promql.ParenExpr{Expr: child}, nil
	case *promql.UnaryExpr:
		child, err := rewritePromExpr(value.Expr, enforced)
		if err != nil {
			return nil, err
		}
		return &promql.UnaryExpr{Op: value.Op, Expr: child}, nil
	case *promql.StepInvariantExpr:
		child, err := rewritePromExpr(value.Expr, enforced)
		if err != nil {
			return nil, err
		}
		return &promql.StepInvariantExpr{Expr: child}, nil
	case *promql.NumberLiteral:
		return &promql.NumberLiteral{Val: value.Val}, nil
	case *promql.StringLiteral:
		return &promql.StringLiteral{Val: value.Val}, nil
	default:
		return nil, fmt.Errorf("unsupported expression type %T", expr)
	}
}

func rewritePromCall(call *promql.Call, enforced [][]*labels.Matcher) (promql.Expr, error) {
	args := make(promql.Expressions, len(call.Args))
	var matrixIndex = -1
	var matrices []promql.Expr
	for i, arg := range call.Args {
		matrix, ok := arg.(*promql.MatrixSelector)
		if !ok {
			rewritten, err := rewritePromExpr(arg, enforced)
			if err != nil {
				return nil, err
			}
			args[i] = rewritten
			continue
		}
		if matrixIndex != -1 {
			return nil, fmt.Errorf("function %q has multiple matrix arguments, which is unsupported with OR policies", call.Func.Name)
		}
		if call.Func.Name == "absent_over_time" {
			return nil, errorsForAbsent(call.Func.Name)
		}
		matrixIndex = i
		matrices = make([]promql.Expr, 0, len(enforced))
		vector, ok := matrix.VectorSelector.(*promql.VectorSelector)
		if !ok {
			return nil, fmt.Errorf("function %q has an unexpected matrix selector", call.Func.Name)
		}
		for _, selector := range enforced {
			matrices = append(matrices, &promql.MatrixSelector{VectorSelector: clonePromVector(vector, selector), Range: matrix.Range})
		}
	}
	if matrixIndex == -1 {
		return &promql.Call{Func: call.Func, Args: args}, nil
	}
	if call.Func.ReturnType != promql.ValueTypeVector {
		return nil, fmt.Errorf("function %q returns %s from a matrix and is unsupported with OR policies", call.Func.Name, call.Func.ReturnType)
	}
	branches := make([]promql.Expr, 0, len(matrices))
	for _, matrix := range matrices {
		branchArgs := append(promql.Expressions(nil), args...)
		branchArgs[matrixIndex] = matrix
		branches = append(branches, &promql.Call{Func: call.Func, Args: branchArgs})
	}
	return promOr(branches), nil
}

func rewriteLokiSample(expr logql.SampleExpr, enforced [][]*labels.Matcher) (logql.SampleExpr, error) {
	switch value := expr.(type) {
	case *logql.RangeAggregationExpr:
		if value.Operation == logql.OpRangeTypeAbsent {
			return nil, errorsForAbsent(value.Operation)
		}
		branches := make([]logql.SampleExpr, 0, len(enforced))
		for _, selector := range enforced {
			clone, err := logql.ParseExpr(value.String())
			if err != nil {
				return nil, fmt.Errorf("clone range aggregation: %w", err)
			}
			appendLokiMatchers(clone, selector)
			branch, ok := clone.(logql.SampleExpr)
			if !ok {
				return nil, fmt.Errorf("cloned range aggregation has type %T", clone)
			}
			branches = append(branches, branch)
		}
		return lokiOr(branches), nil
	case *logql.VectorAggregationExpr:
		left, err := rewriteLokiSample(value.Left, enforced)
		if err != nil {
			return nil, err
		}
		return &logql.VectorAggregationExpr{Left: left, Grouping: value.Grouping, Params: value.Params, Operation: value.Operation}, nil
	case *logql.BinOpExpr:
		left, err := rewriteLokiSample(value.SampleExpr, enforced)
		if err != nil {
			return nil, err
		}
		right, err := rewriteLokiSample(value.RHS, enforced)
		if err != nil {
			return nil, err
		}
		return &logql.BinOpExpr{SampleExpr: left, RHS: right, Op: value.Op, Opts: value.Opts}, nil
	case *logql.LabelReplaceExpr:
		left, err := rewriteLokiSample(value.Left, enforced)
		if err != nil {
			return nil, err
		}
		copy := *value
		copy.Left = left
		return &copy, nil
	case *logql.LiteralExpr, *logql.VectorExpr:
		return value, nil
	case *logql.MultiVariantExpr:
		return nil, fmt.Errorf("variants expressions are unsupported with OR policies")
	default:
		return nil, fmt.Errorf("unsupported sample expression type %T", expr)
	}
}

func appendPromMatchers(expr promql.Expr, matchers []*labels.Matcher) {
	promql.Inspect(expr, func(node promql.Node, _ []promql.Node) error {
		selector, ok := node.(*promql.VectorSelector)
		if ok {
			selector.LabelMatchers = append(selector.LabelMatchers, cloneMatchers(matchers)...)
		}
		return nil
	})
}

func appendLokiMatchers(expr logql.Expr, matchers []*labels.Matcher) {
	expr.Walk(func(node logql.Expr) bool {
		selector, ok := node.(*logql.MatchersExpr)
		if ok {
			selector.AppendMatchers(cloneMatchers(matchers))
		}
		return true
	})
}

func clonePromVector(value *promql.VectorSelector, enforced []*labels.Matcher) *promql.VectorSelector {
	return &promql.VectorSelector{
		Name:           value.Name,
		OriginalOffset: value.OriginalOffset,
		Offset:         value.Offset,
		Timestamp:      cloneInt64(value.Timestamp),
		StartOrEnd:     value.StartOrEnd,
		LabelMatchers:  append(cloneMatchers(value.LabelMatchers), cloneMatchers(enforced)...),
	}
}

func clonePromVectorMatching(value *promql.VectorMatching) *promql.VectorMatching {
	if value == nil {
		return nil
	}
	return &promql.VectorMatching{Card: value.Card, MatchingLabels: append([]string(nil), value.MatchingLabels...), On: value.On, Include: append([]string(nil), value.Include...)}
}

func cloneInt64(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func promOr(values []promql.Expr) promql.Expr {
	result := values[0]
	for _, value := range values[1:] {
		result = &promql.BinaryExpr{Op: promql.LOR, LHS: result, RHS: value}
	}
	return result
}

func lokiOr(values []logql.SampleExpr) logql.SampleExpr {
	result := values[0]
	for _, value := range values[1:] {
		result = &logql.BinOpExpr{SampleExpr: result, RHS: value, Op: logql.OpTypeOr}
	}
	return result
}

func errorsForAbsent(name string) error {
	return fmt.Errorf("%s is unsupported with OR policies because branch-wise absence is not equivalent to absence across the union", name)
}

func combineSelector(original []*labels.Matcher, enforced [][]*labels.Matcher) []string {
	result := make([]string, 0, len(enforced))
	for _, selector := range enforced {
		combined := append(cloneMatchers(original), cloneMatchers(selector)...)
		result = append(result, matcherString(combined))
	}
	return result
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
