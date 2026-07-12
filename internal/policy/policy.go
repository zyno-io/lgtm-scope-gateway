package policy

import (
	"fmt"

	"github.com/prometheus/prometheus/model/labels"

	"github.com/zyno-io/lgtm-scope-gateway/internal/config"
)

type Resolver struct {
	principals map[string]Resolved
}

type Resolved struct {
	Name     string
	Matchers []*labels.Matcher
}

func NewResolver(cfg *config.Config) (*Resolver, error) {
	globals, err := buildMatchers(cfg.Globals.Matchers)
	if err != nil {
		return nil, fmt.Errorf("build global matchers: %w", err)
	}
	scopes := make(map[string]Resolved, len(cfg.Scopes))
	for name, scope := range cfg.Scopes {
		scopeMatchers, err := buildMatchers(scope.Matchers)
		if err != nil {
			return nil, fmt.Errorf("build scope %q matchers: %w", name, err)
		}
		combined := make([]*labels.Matcher, 0, len(globals)+len(scopeMatchers))
		combined = append(combined, cloneMatchers(globals)...)
		combined = append(combined, scopeMatchers...)
		scopes[name] = Resolved{Name: name, Matchers: combined}
	}

	principals := make(map[string]Resolved, len(cfg.Principals))
	for principal, scopeName := range cfg.Principals {
		scope, exists := scopes[scopeName]
		if !exists {
			return nil, fmt.Errorf("principal %q references unknown scope %q", principal, scopeName)
		}
		principals[principal] = Resolved{Name: scope.Name, Matchers: cloneMatchers(scope.Matchers)}
	}
	return &Resolver{principals: principals}, nil
}

func (r *Resolver) Resolve(principal string) (Resolved, bool) {
	resolved, ok := r.principals[principal]
	if !ok {
		return Resolved{}, false
	}
	resolved.Matchers = cloneMatchers(resolved.Matchers)
	return resolved, true
}

func buildMatchers(values []config.MatcherConfig) ([]*labels.Matcher, error) {
	result := make([]*labels.Matcher, 0, len(values))
	for _, value := range values {
		matcher, err := config.ParseMatcher(value)
		if err != nil {
			return nil, err
		}
		result = append(result, matcher)
	}
	return result, nil
}

func cloneMatchers(values []*labels.Matcher) []*labels.Matcher {
	result := make([]*labels.Matcher, 0, len(values))
	for _, value := range values {
		copy := *value
		result = append(result, &copy)
	}
	return result
}
