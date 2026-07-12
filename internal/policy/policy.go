package policy

import (
	"fmt"

	"github.com/prometheus/prometheus/model/labels"

	"github.com/zyno-io/lgtm-scope-gateway/internal/config"
)

type Resolver struct {
	principals    map[string]Resolved
	organizations map[string]Resolved
}

type Resolved struct {
	Name      string
	Selectors [][]*labels.Matcher
}

func NewResolver(cfg *config.Config) (*Resolver, error) {
	var globals []*labels.Matcher
	if len(cfg.Globals.CompiledSelectors) == 1 {
		globals = cfg.Globals.CompiledSelectors[0]
	}
	scopes := make(map[string]Resolved, len(cfg.Scopes))
	for name, scope := range cfg.Scopes {
		if len(scope.CompiledSelectors) == 0 {
			return nil, fmt.Errorf("scope %q has no compiled selectors", name)
		}
		selectors := make([][]*labels.Matcher, 0, len(scope.CompiledSelectors))
		for _, scopeMatchers := range scope.CompiledSelectors {
			if len(scopeMatchers) == 0 {
				return nil, fmt.Errorf("scope %q contains an empty compiled selector", name)
			}
			combined := make([]*labels.Matcher, 0, len(globals)+len(scopeMatchers))
			combined = append(combined, cloneMatchers(globals)...)
			combined = append(combined, cloneMatchers(scopeMatchers)...)
			selectors = append(selectors, combined)
		}
		scopes[name] = Resolved{Name: name, Selectors: selectors}
	}

	principals := make(map[string]Resolved, len(cfg.Principals))
	for principal, scopeName := range cfg.Principals {
		scope, exists := scopes[scopeName]
		if !exists {
			return nil, fmt.Errorf("principal %q references unknown scope %q", principal, scopeName)
		}
		principals[principal] = Resolved{Name: scope.Name, Selectors: cloneSelectors(scope.Selectors)}
	}
	organizations := make(map[string]Resolved, len(cfg.Organizations))
	for organization, scopeName := range cfg.Organizations {
		scope, exists := scopes[scopeName]
		if !exists {
			return nil, fmt.Errorf("organization %q references unknown scope %q", organization, scopeName)
		}
		organizations[organization] = Resolved{Name: scope.Name, Selectors: cloneSelectors(scope.Selectors)}
	}
	return &Resolver{principals: principals, organizations: organizations}, nil
}

// Resolve gives an explicitly mapped Grafana organization precedence over a
// principal mapping. This lets an administrator who belongs to several
// organizations receive the scope of the organization currently selected in
// Grafana. An unmapped organization falls back to the exact principal mapping.
func (r *Resolver) Resolve(principal, organization string) (Resolved, bool) {
	resolved, ok := r.organizations[organization]
	if !ok {
		resolved, ok = r.principals[principal]
	}
	if !ok {
		return Resolved{}, false
	}
	resolved.Selectors = cloneSelectors(resolved.Selectors)
	return resolved, true
}

func cloneSelectors(values [][]*labels.Matcher) [][]*labels.Matcher {
	result := make([][]*labels.Matcher, 0, len(values))
	for _, value := range values {
		result = append(result, cloneMatchers(value))
	}
	return result
}

func cloneMatchers(values []*labels.Matcher) []*labels.Matcher {
	result := make([]*labels.Matcher, 0, len(values))
	for _, value := range values {
		copy := *value
		result = append(result, &copy)
	}
	return result
}
