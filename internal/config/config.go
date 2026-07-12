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
	"gopkg.in/yaml.v3"
)

const (
	defaultIdentityHeader  = "X-Grafana-User"
	defaultTokenHeader     = "X-LGTM-Gateway-Token"
	defaultTokenEnv        = "LGTM_GATEWAY_TOKEN"
	defaultListenAddress   = ":8080"
	defaultRequestTimeout  = 60 * time.Second
	defaultShutdownTimeout = 10 * time.Second
	defaultMaxBodyBytes    = int64(1 << 20)
	defaultMaxQueryBytes   = 64 << 10
	defaultMaxConcurrency  = 8
	minimumTokenBytes      = 32
)

var scopeNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var pathPrefixPattern = regexp.MustCompile(`^/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*$`)

type Config struct {
	Server         ServerConfig            `yaml:"server"`
	Authentication AuthenticationConfig    `yaml:"authentication"`
	Backends       BackendsConfig          `yaml:"backends"`
	Globals        PolicyConfig            `yaml:"globals"`
	Principals     map[string]string       `yaml:"principals"`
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
	IdentityHeader string `yaml:"identity_header"`
	TokenHeader    string `yaml:"token_header"`
	TokenEnv       string `yaml:"token_env"`
	Token          string `yaml:"-"`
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
	Matchers []MatcherConfig `yaml:"matchers"`
}

type MatcherConfig struct {
	Label    string `yaml:"label"`
	Operator string `yaml:"operator"`
	Value    string `yaml:"value"`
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
	if strings.EqualFold(c.Authentication.IdentityHeader, c.Authentication.TokenHeader) {
		return errors.New("authentication identity and token headers must be different")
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

	globalLabels, err := validatePolicy("globals", c.Globals, false)
	if err != nil {
		return err
	}
	if len(c.Scopes) == 0 {
		return errors.New("at least one scope is required")
	}
	for name, scope := range c.Scopes {
		if !scopeNamePattern.MatchString(name) {
			return fmt.Errorf("scope name %q must match %s", name, scopeNamePattern)
		}
		scopeLabels, err := validatePolicy("scope "+name, scope, true)
		if err != nil {
			return err
		}
		for label := range scopeLabels {
			if _, exists := globalLabels[label]; exists {
				return fmt.Errorf("scope %q redefines global matcher label %q", name, label)
			}
		}
	}
	if len(c.Principals) == 0 {
		return errors.New("at least one principal is required")
	}
	for principal, scope := range c.Principals {
		if principal != strings.TrimSpace(principal) || !validHeaderValue(principal) {
			return fmt.Errorf("principal %q must be a valid non-empty HTTP header value with no surrounding whitespace", principal)
		}
		if _, exists := c.Scopes[scope]; !exists {
			return fmt.Errorf("principal %q references unknown scope %q", principal, scope)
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

func validatePolicy(name string, policy PolicyConfig, required bool) (map[string]struct{}, error) {
	if required && len(policy.Matchers) == 0 {
		return nil, fmt.Errorf("%s must contain at least one matcher", name)
	}
	seen := make(map[string]struct{}, len(policy.Matchers))
	for i, matcher := range policy.Matchers {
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
	}
	return seen, nil
}

func ParseMatcher(matcher MatcherConfig) (*labels.Matcher, error) {
	matchType, err := parseMatchType(matcher.Operator)
	if err != nil {
		return nil, err
	}
	return labels.NewMatcher(matchType, matcher.Label, matcher.Value)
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
