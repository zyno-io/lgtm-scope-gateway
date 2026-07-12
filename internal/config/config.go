package config

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/prometheus/common/model"
	"github.com/prometheus/prometheus/model/labels"
	promql "github.com/prometheus/prometheus/promql/parser"
	"gopkg.in/yaml.v3"
)

const (
	defaultIdentityHeader     = "X-Grafana-User"
	defaultOrganizationHeader = "X-Grafana-Org-Id"
	defaultTokenHeader        = "X-LGTM-Gateway-Token"
	defaultTokenEnv           = "LGTM_GATEWAY_TOKEN"
	defaultListenAddress      = ":8080"
	defaultRequestTimeout     = 60 * time.Second
	defaultShutdownTimeout    = 10 * time.Second
	defaultMaxBodyBytes       = int64(1 << 20)
	defaultMaxQueryBytes      = 64 << 10
	defaultMaxConcurrency     = 8
	minimumTokenBytes         = 32
	maxPolicySelectors        = 8
)

var scopeNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var pathPrefixPattern = regexp.MustCompile(`^/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*$`)
var organizationIDPattern = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)

type Config struct {
	Server         ServerConfig            `yaml:"server"`
	Authentication AuthenticationConfig    `yaml:"authentication"`
	Backends       BackendsConfig          `yaml:"backends"`
	Globals        PolicyConfig            `yaml:"globals"`
	Principals     map[string]string       `yaml:"principals"`
	Organizations  map[string]string       `yaml:"organizations"`
	Scopes         map[string]PolicyConfig `yaml:"scopes"`
}

type ServerConfig struct {
	ListenAddress                 string        `yaml:"listen_address"`
	RequestTimeout                time.Duration `yaml:"request_timeout"`
	ShutdownTimeout               time.Duration `yaml:"shutdown_timeout"`
	MaxBodyBytes                  int64         `yaml:"max_body_bytes"`
	MaxQueryBytes                 int           `yaml:"max_query_bytes"`
	MaxConcurrentRequestsPerScope int           `yaml:"max_concurrent_requests_per_scope"`
}

type AuthenticationConfig struct {
	IdentityHeader     string `yaml:"identity_header"`
	OrganizationHeader string `yaml:"organization_header"`
	TokenHeader        string `yaml:"token_header"`
	TokenEnv           string `yaml:"token_env"`
	Token              string `yaml:"-"`
}

type BackendsConfig struct {
	Loki  BackendConfig `yaml:"loki"`
	Mimir BackendConfig `yaml:"mimir"`
}

type BackendConfig struct {
	PathPrefix string   `yaml:"path_prefix"`
	Upstream   string   `yaml:"upstream"`
	URL        *url.URL `yaml:"-"`
}

type PolicyConfig struct {
	Selectors         []string            `yaml:"-"`
	LegacyMatchers    []MatcherConfig     `yaml:"-"`
	CompiledSelectors [][]*labels.Matcher `yaml:"-"`
}

type MatcherConfig struct {
	Label    string `yaml:"label"`
	Operator string `yaml:"operator"`
	Value    string `yaml:"value"`
}

func (p *PolicyConfig) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		var selector string
		if err := node.Decode(&selector); err != nil {
			return err
		}
		p.Selectors = []string{selector}
		return nil
	case yaml.SequenceNode:
		return node.Decode(&p.Selectors)
	case yaml.MappingNode:
		seenFields := make(map[string]struct{}, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			field := node.Content[i].Value
			if field != "matchers" {
				return fmt.Errorf("unknown policy field %q", field)
			}
			if _, exists := seenFields[field]; exists {
				return fmt.Errorf("duplicate policy field %q", field)
			}
			seenFields[field] = struct{}{}
			if err := validateLegacyMatcherNodes(node.Content[i+1]); err != nil {
				return err
			}
			if err := node.Content[i+1].Decode(&p.LegacyMatchers); err != nil {
				return err
			}
		}
		return nil
	default:
		return errors.New("policy must be a selector string or an array of selector strings")
	}
}

func validateLegacyMatcherNodes(node *yaml.Node) error {
	if node.Kind != yaml.SequenceNode {
		return errors.New("policy matchers must be an array")
	}
	for i, matcher := range node.Content {
		if matcher.Kind != yaml.MappingNode {
			return fmt.Errorf("policy matcher %d must be a mapping", i)
		}
		seen := make(map[string]struct{}, len(matcher.Content)/2)
		for j := 0; j < len(matcher.Content); j += 2 {
			field := matcher.Content[j].Value
			switch field {
			case "label", "operator", "value":
			default:
				return fmt.Errorf("unknown matcher field %q", field)
			}
			if _, exists := seen[field]; exists {
				return fmt.Errorf("duplicate matcher field %q", field)
			}
			seen[field] = struct{}{}
		}
	}
	return nil
}

func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()

	cfg := &Config{}
	decoder := yaml.NewDecoder(f)
	decoder.KnownFields(true)
	if err := decoder.Decode(cfg); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("decode config: multiple YAML documents are not supported")
		}
		return nil, fmt.Errorf("decode config: %w", err)
	}

	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) applyDefaults() {
	if c.Server.ListenAddress == "" {
		c.Server.ListenAddress = defaultListenAddress
	}
	if c.Server.RequestTimeout == 0 {
		c.Server.RequestTimeout = defaultRequestTimeout
	}
	if c.Server.ShutdownTimeout == 0 {
		c.Server.ShutdownTimeout = defaultShutdownTimeout
	}
	if c.Server.MaxBodyBytes == 0 {
		c.Server.MaxBodyBytes = defaultMaxBodyBytes
	}
	if c.Server.MaxQueryBytes == 0 {
		c.Server.MaxQueryBytes = defaultMaxQueryBytes
	}
	if c.Server.MaxConcurrentRequestsPerScope == 0 {
		c.Server.MaxConcurrentRequestsPerScope = defaultMaxConcurrency
	}
	if c.Authentication.IdentityHeader == "" {
		c.Authentication.IdentityHeader = defaultIdentityHeader
	}
	if c.Authentication.OrganizationHeader == "" {
		c.Authentication.OrganizationHeader = defaultOrganizationHeader
	}
	if c.Authentication.TokenHeader == "" {
		c.Authentication.TokenHeader = defaultTokenHeader
	}
	if c.Authentication.TokenEnv == "" {
		c.Authentication.TokenEnv = defaultTokenEnv
	}
	if c.Backends.Loki.PathPrefix == "" {
		c.Backends.Loki.PathPrefix = "/loki"
	}
	if c.Backends.Mimir.PathPrefix == "" {
		c.Backends.Mimir.PathPrefix = "/mimir"
	}
}

func (c *Config) validate() error {
	if c.Server.RequestTimeout <= 0 || c.Server.ShutdownTimeout <= 0 {
		return errors.New("server timeouts must be positive")
	}
	if c.Server.MaxBodyBytes <= 0 || c.Server.MaxQueryBytes <= 0 || c.Server.MaxConcurrentRequestsPerScope <= 0 {
		return errors.New("server request limits must be positive")
	}
	if !validHeaderName(c.Authentication.IdentityHeader) {
		return fmt.Errorf("authentication.identity_header %q is invalid", c.Authentication.IdentityHeader)
	}
	if !validHeaderName(c.Authentication.OrganizationHeader) {
		return fmt.Errorf("authentication.organization_header %q is invalid", c.Authentication.OrganizationHeader)
	}
	if !validHeaderName(c.Authentication.TokenHeader) {
		return fmt.Errorf("authentication.token_header %q is invalid", c.Authentication.TokenHeader)
	}
	c.Authentication.Token = os.Getenv(c.Authentication.TokenEnv)
	if c.Authentication.Token == "" {
		return fmt.Errorf("authentication token environment variable %q is empty", c.Authentication.TokenEnv)
	}
	if len(c.Authentication.Token) < minimumTokenBytes {
		return fmt.Errorf("authentication token environment variable %q must contain at least %d bytes", c.Authentication.TokenEnv, minimumTokenBytes)
	}
	if strings.EqualFold(c.Authentication.IdentityHeader, c.Authentication.OrganizationHeader) ||
		strings.EqualFold(c.Authentication.IdentityHeader, c.Authentication.TokenHeader) ||
		strings.EqualFold(c.Authentication.OrganizationHeader, c.Authentication.TokenHeader) {
		return errors.New("authentication identity, organization, and token headers must be different")
	}

	if err := validateBackend("loki", &c.Backends.Loki); err != nil {
		return err
	}
	if err := validateBackend("mimir", &c.Backends.Mimir); err != nil {
		return err
	}
	if c.Backends.Loki.PathPrefix == c.Backends.Mimir.PathPrefix {
		return errors.New("backend path prefixes must be different")
	}
	if strings.HasPrefix(c.Backends.Loki.PathPrefix+"/", c.Backends.Mimir.PathPrefix+"/") ||
		strings.HasPrefix(c.Backends.Mimir.PathPrefix+"/", c.Backends.Loki.PathPrefix+"/") {
		return errors.New("backend path prefixes cannot overlap")
	}

	globalSelectors, err := validatePolicy("globals", c.Globals, false)
	if err != nil {
		return err
	}
	if len(globalSelectors) > 1 {
		return errors.New("globals must contain a single selector")
	}
	c.Globals.CompiledSelectors = globalSelectors
	globalLabels := make(map[string]struct{})
	if len(globalSelectors) == 1 {
		for _, matcher := range globalSelectors[0] {
			globalLabels[matcher.Name] = struct{}{}
		}
	}
	if len(c.Scopes) == 0 {
		return errors.New("at least one scope is required")
	}
	for name, scope := range c.Scopes {
		if !scopeNamePattern.MatchString(name) {
			return fmt.Errorf("scope name %q must match %s", name, scopeNamePattern)
		}
		scopeSelectors, err := validatePolicy("scope "+name, scope, true)
		if err != nil {
			return err
		}
		for _, selector := range scopeSelectors {
			for _, matcher := range selector {
				if _, exists := globalLabels[matcher.Name]; exists {
					return fmt.Errorf("scope %q redefines global matcher label %q", name, matcher.Name)
				}
			}
		}
		scope.CompiledSelectors = scopeSelectors
		c.Scopes[name] = scope
	}
	if len(c.Principals) == 0 && len(c.Organizations) == 0 {
		return errors.New("at least one principal or organization is required")
	}
	for principal, scope := range c.Principals {
		if principal != strings.TrimSpace(principal) || !validHeaderValue(principal) {
			return fmt.Errorf("principal %q must be a valid non-empty HTTP header value with no surrounding whitespace", principal)
		}
		if _, exists := c.Scopes[scope]; !exists {
			return fmt.Errorf("principal %q references unknown scope %q", principal, scope)
		}
	}
	for organization, scope := range c.Organizations {
		if !organizationIDPattern.MatchString(organization) {
			return fmt.Errorf("organization %q must be a positive decimal Grafana organization ID", organization)
		}
		if _, exists := c.Scopes[scope]; !exists {
			return fmt.Errorf("organization %q references unknown scope %q", organization, scope)
		}
	}
	return nil
}

func validateBackend(name string, backend *BackendConfig) error {
	if !pathPrefixPattern.MatchString(backend.PathPrefix) {
		return fmt.Errorf("backend %s path_prefix %q must match %s", name, backend.PathPrefix, pathPrefixPattern)
	}
	for _, segment := range strings.Split(strings.TrimPrefix(backend.PathPrefix, "/"), "/") {
		if segment == "." || segment == ".." {
			return fmt.Errorf("backend %s path_prefix %q cannot contain dot segments", name, backend.PathPrefix)
		}
	}
	u, err := url.Parse(backend.Upstream)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("backend %s upstream must be an absolute HTTP(S) URL", name)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("backend %s upstream scheme must be http or https", name)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("backend %s upstream cannot contain a query or fragment", name)
	}
	backend.URL = u
	return nil
}

func validatePolicy(name string, policy PolicyConfig, required bool) ([][]*labels.Matcher, error) {
	if len(policy.Selectors) != 0 && len(policy.LegacyMatchers) != 0 {
		return nil, fmt.Errorf("%s cannot mix selector syntax and legacy matchers", name)
	}
	if len(policy.Selectors) > maxPolicySelectors {
		return nil, fmt.Errorf("%s cannot contain more than %d selectors", name, maxPolicySelectors)
	}
	if len(policy.LegacyMatchers) != 0 {
		selector, err := validateLegacyMatchers(name, policy.LegacyMatchers)
		if err != nil {
			return nil, err
		}
		return [][]*labels.Matcher{selector}, nil
	}
	if required && len(policy.Selectors) == 0 {
		return nil, fmt.Errorf("%s must contain at least one selector", name)
	}

	parser := promql.NewParser(promql.Options{})
	result := make([][]*labels.Matcher, 0, len(policy.Selectors))
	seenSelectors := make(map[string]struct{}, len(policy.Selectors))
	for i, selector := range policy.Selectors {
		selector = strings.TrimSpace(selector)
		if !strings.HasPrefix(selector, "{") || !strings.HasSuffix(selector, "}") {
			return nil, fmt.Errorf("%s selector %d must use label-selector syntax {...}", name, i)
		}
		matchers, err := parser.ParseMetricSelector(selector)
		if err != nil {
			return nil, fmt.Errorf("%s selector %d: %w", name, i, err)
		}
		if len(matchers) == 0 {
			return nil, fmt.Errorf("%s selector %d must contain at least one matcher", name, i)
		}
		if err := validateCompiledMatchers(name, i, matchers); err != nil {
			return nil, err
		}
		normalized := matcherString(matchers)
		if _, exists := seenSelectors[normalized]; exists {
			return nil, fmt.Errorf("%s contains duplicate selector %q", name, normalized)
		}
		seenSelectors[normalized] = struct{}{}
		result = append(result, matchers)
	}
	return result, nil
}

func validateLegacyMatchers(name string, matchers []MatcherConfig) ([]*labels.Matcher, error) {
	seen := make(map[string]struct{}, len(matchers))
	result := make([]*labels.Matcher, 0, len(matchers))
	for i, matcher := range matchers {
		if !model.LegacyValidation.IsValidLabelName(matcher.Label) {
			return nil, fmt.Errorf("%s matcher %d has invalid label %q", name, i, matcher.Label)
		}
		if _, exists := seen[matcher.Label]; exists {
			return nil, fmt.Errorf("%s contains duplicate matcher label %q", name, matcher.Label)
		}
		seen[matcher.Label] = struct{}{}
		matchType, err := parseMatchType(matcher.Operator)
		if err != nil {
			return nil, fmt.Errorf("%s matcher %q: %w", name, matcher.Label, err)
		}
		compiledMatcher, err := labels.NewMatcher(matchType, matcher.Label, matcher.Value)
		if err != nil {
			return nil, fmt.Errorf("%s matcher %q: %w", name, matcher.Label, err)
		}
		if compiledMatcher.Matches("") {
			return nil, fmt.Errorf("%s matcher %q must not match an empty label value", name, matcher.Label)
		}
		result = append(result, compiledMatcher)
	}
	return result, nil
}

func validateCompiledMatchers(name string, selectorIndex int, matchers []*labels.Matcher) error {
	seen := make(map[string]struct{}, len(matchers))
	for _, matcher := range matchers {
		if _, exists := seen[matcher.Name]; exists {
			return fmt.Errorf("%s selector %d contains duplicate matcher label %q", name, selectorIndex, matcher.Name)
		}
		seen[matcher.Name] = struct{}{}
		if matcher.Type != labels.MatchEqual && matcher.Type != labels.MatchRegexp {
			return fmt.Errorf("%s selector %d matcher %q uses unsupported operator %q; only = and =~ are allowed", name, selectorIndex, matcher.Name, matcher.Type)
		}
		if matcher.Matches("") {
			return fmt.Errorf("%s selector %d matcher %q must not match an empty label value", name, selectorIndex, matcher.Name)
		}
	}
	return nil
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

func parseMatchType(operator string) (labels.MatchType, error) {
	switch operator {
	case "=":
		return labels.MatchEqual, nil
	case "=~":
		return labels.MatchRegexp, nil
	default:
		return 0, fmt.Errorf("unsupported enforcement operator %q; only = and =~ are allowed", operator)
	}
}

func validHeaderName(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && !strings.ContainsRune("!#$%&'*+-.^_`|~", r) {
			return false
		}
	}
	return true
}

func validHeaderValue(value string) bool {
	if value == "" || len(value) > 512 || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
