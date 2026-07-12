package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/prometheus/model/labels"
	"github.com/zyno-io/lgtm-scope-gateway/internal/config"
	"github.com/zyno-io/lgtm-scope-gateway/internal/policy"
	"github.com/zyno-io/lgtm-scope-gateway/internal/rewrite"
)

const errorType = "lgtm-scope-gateway"

const maxSelectorParameters = 32

type fanoutMergeKind int

const (
	mergeNone fanoutMergeKind = iota
	mergeLokiStreams
	mergeStringData
	mergeLokiIndexStats
)

type rewritePlan struct {
	parameter string
	values    []string
	location  parameterLocation
	merge     fanoutMergeKind
}

var strippedUpstreamHeaders = []string{
	"Authorization",
	"Cookie",
	"Proxy-Authorization",
	"X-Grafana-Org-Id",
	"X-Scope-OrgID",
}

type Server struct {
	cfg         *config.Config
	resolver    *policy.Resolver
	logger      *slog.Logger
	metrics     *metrics
	loki        *httputil.ReverseProxy
	mimir       *httputil.ReverseProxy
	handler     http.Handler
	scopeLimits map[string]chan struct{}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.status != 0 {
		return
	}
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(body []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(body)
}

func New(cfg *config.Config, logger *slog.Logger, registerer prometheus.Registerer, gatherer prometheus.Gatherer) (*Server, error) {
	resolver, err := policy.NewResolver(cfg)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	if registerer == nil {
		registerer = prometheus.DefaultRegisterer
	}
	if gatherer == nil {
		gatherer = prometheus.DefaultGatherer
	}

	server := &Server{
		cfg:         cfg,
		resolver:    resolver,
		logger:      logger,
		metrics:     newMetrics(registerer),
		scopeLimits: make(map[string]chan struct{}, len(cfg.Scopes)),
	}
	for scope := range cfg.Scopes {
		server.scopeLimits[scope] = make(chan struct{}, cfg.Server.MaxConcurrentRequestsPerScope)
	}
	server.loki = server.newReverseProxy("loki", cfg.Backends.Loki.URL)
	server.mimir = server.newReverseProxy("mimir", cfg.Backends.Mimir.URL)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	mux.Handle("GET /metrics", promhttp.HandlerFor(gatherer, promhttp.HandlerOpts{}))
	mux.HandleFunc("/", server.serve)
	server.handler = mux
	return server, nil
}

func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) serve(w http.ResponseWriter, request *http.Request) {
	started := time.Now()
	backend, trimmedPath, proxy := s.route(request.URL.Path)
	if proxy == nil {
		s.metrics.requests.WithLabelValues("none", "not_found").Inc()
		writeError(w, http.StatusNotFound, "not found")
		return
	}

	identity, organization, scope, ok := s.authorize(request)
	if !ok {
		s.metrics.requests.WithLabelValues(backend, "denied").Inc()
		s.logger.Warn("request denied", "backend", backend, "method", request.Method, "path", trimmedPath, "remote", request.RemoteAddr)
		writeError(w, http.StatusForbidden, "access denied")
		return
	}
	if !s.acquireScope(scope.Name) {
		s.metrics.requests.WithLabelValues(backend, "rate_limited").Inc()
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusTooManyRequests, "scope concurrency limit exceeded")
		return
	}
	defer s.releaseScope(scope.Name)

	parameters, err := readRequestParameters(request, s.cfg.Server.MaxBodyBytes)
	var plan rewritePlan
	if err == nil {
		plan, err = s.rewriteRequest(backend, trimmedPath, request.Method, parameters, scope.Selectors)
	}
	if err != nil {
		s.metrics.requests.WithLabelValues(backend, "rejected").Inc()
		s.logger.Info("request rejected", "backend", backend, "scope", scope.Name, "identity", identity, "organization", organization, "method", request.Method, "path", trimmedPath, "error", err)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if plan.merge == mergeNone {
		parameters.commit()
	}
	request.URL.Path = trimmedPath
	request.URL.RawPath = ""
	request.Header.Del(s.cfg.Authentication.TokenHeader)
	request.Header.Del(s.cfg.Authentication.IdentityHeader)
	request.Header.Del(s.cfg.Authentication.OrganizationHeader)
	for _, header := range strippedUpstreamHeaders {
		request.Header.Del(header)
	}
	for header := range request.Header {
		if strings.HasPrefix(strings.ToLower(header), "x-grafana-") {
			request.Header.Del(header)
		}
	}
	request.Header.Set("X-LGTM-Scope", scope.Name)

	ctx, cancel := context.WithTimeout(request.Context(), s.cfg.Server.RequestTimeout)
	defer cancel()
	request = request.WithContext(ctx)
	recorder := &statusRecorder{ResponseWriter: w}
	if plan.merge == mergeNone {
		proxy.ServeHTTP(recorder, request)
	} else {
		s.serveFanout(recorder, request, proxy, parameters, plan)
	}
	status := recorder.status
	if status == 0 {
		status = http.StatusOK
	}
	outcome := "success"
	if status >= 400 {
		outcome = "upstream_error"
	}
	s.metrics.requests.WithLabelValues(backend, outcome).Inc()
	s.metrics.duration.WithLabelValues(backend).Observe(time.Since(started).Seconds())
	s.logger.Info("request complete", "backend", backend, "scope", scope.Name, "identity", identity, "organization", organization, "method", request.Method, "path", trimmedPath, "status", status, "duration_ms", time.Since(started).Milliseconds())
}

func (s *Server) acquireScope(scope string) bool {
	limit, exists := s.scopeLimits[scope]
	if !exists {
		return false
	}
	select {
	case limit <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *Server) releaseScope(scope string) {
	limit, exists := s.scopeLimits[scope]
	if exists {
		<-limit
	}
}

func (s *Server) route(path string) (string, string, *httputil.ReverseProxy) {
	if strings.HasPrefix(path, s.cfg.Backends.Loki.PathPrefix+"/") {
		return "loki", strings.TrimPrefix(path, s.cfg.Backends.Loki.PathPrefix), s.loki
	}
	if strings.HasPrefix(path, s.cfg.Backends.Mimir.PathPrefix+"/") {
		return "mimir", strings.TrimPrefix(path, s.cfg.Backends.Mimir.PathPrefix), s.mimir
	}
	return "", "", nil
}

func (s *Server) authorize(request *http.Request) (string, string, policy.Resolved, bool) {
	tokens := request.Header.Values(s.cfg.Authentication.TokenHeader)
	identities := request.Header.Values(s.cfg.Authentication.IdentityHeader)
	organizations := request.Header.Values(s.cfg.Authentication.OrganizationHeader)
	if len(tokens) != 1 || len(identities) > 1 || len(organizations) > 1 {
		return "", "", policy.Resolved{}, false
	}
	providedToken := sha256.Sum256([]byte(tokens[0]))
	expectedToken := sha256.Sum256([]byte(s.cfg.Authentication.Token))
	if subtle.ConstantTimeCompare(providedToken[:], expectedToken[:]) != 1 {
		return "", "", policy.Resolved{}, false
	}
	var identity string
	if len(identities) == 1 {
		identity = strings.TrimSpace(identities[0])
		if identity == "" || identity != identities[0] {
			return "", "", policy.Resolved{}, false
		}
	}
	var organization string
	if len(organizations) == 1 {
		organization = strings.TrimSpace(organizations[0])
		if organization == "" || organization != organizations[0] {
			return "", "", policy.Resolved{}, false
		}
	}
	if identity == "" && organization == "" {
		return "", "", policy.Resolved{}, false
	}
	resolved, ok := s.resolver.Resolve(identity, organization)
	return identity, organization, resolved, ok
}

func (s *Server) rewriteRequest(backend, path, method string, parameters *requestParameters, enforced [][]*labels.Matcher) (rewritePlan, error) {
	switch backend {
	case "mimir":
		return s.rewriteMimir(path, method, parameters, enforced)
	case "loki":
		return s.rewriteLoki(path, method, parameters, enforced)
	default:
		return rewritePlan{}, errors.New("unknown backend")
	}
}

func (s *Server) rewriteMimir(path, method string, parameters *requestParameters, enforced [][]*labels.Matcher) (rewritePlan, error) {
	switch {
	case path == "/api/v1/query" || path == "/api/v1/query_range" || path == "/api/v1/query_exemplars":
		if method != http.MethodGet && method != http.MethodPost {
			return rewritePlan{}, errors.New("method not allowed")
		}
		err := s.rewriteSingle(parameters, "query", true, func(value string) (string, error) {
			return rewrite.PromQL(value, enforced)
		})
		return rewritePlan{}, err
	case path == "/api/v1/series":
		if method != http.MethodGet && method != http.MethodPost {
			return rewritePlan{}, errors.New("method not allowed")
		}
		err := s.rewriteManyOrDefault(parameters, "match[]", true, nil, func(value string) ([]string, error) {
			return rewrite.PromSelector(value, enforced)
		})
		return rewritePlan{}, err
	case path == "/api/v1/labels":
		if method != http.MethodGet && method != http.MethodPost {
			return rewritePlan{}, errors.New("method not allowed")
		}
		err := s.rewriteManyOrDefault(parameters, "match[]", false, rewrite.Selectors(enforced), func(value string) ([]string, error) {
			return rewrite.PromSelector(value, enforced)
		})
		return rewritePlan{}, err
	case isPrometheusLabelValuesPath(path):
		if method != http.MethodGet {
			return rewritePlan{}, errors.New("method not allowed")
		}
		err := s.rewriteManyOrDefault(parameters, "match[]", false, rewrite.Selectors(enforced), func(value string) ([]string, error) {
			return rewrite.PromSelector(value, enforced)
		})
		return rewritePlan{}, err
	case path == "/api/v1/status/buildinfo":
		if method != http.MethodGet {
			return rewritePlan{}, errors.New("method not allowed")
		}
		return rewritePlan{}, nil
	default:
		return rewritePlan{}, fmt.Errorf("mimir endpoint %q is not allowed", path)
	}
}

func (s *Server) rewriteLoki(path, method string, parameters *requestParameters, enforced [][]*labels.Matcher) (rewritePlan, error) {
	switch {
	case path == "/loki/api/v1/query" || path == "/loki/api/v1/query_range":
		if method != http.MethodGet && method != http.MethodPost {
			return rewritePlan{}, errors.New("method not allowed")
		}
		return s.rewriteLokiSingle(parameters, "query", true, nil, mergeLokiStreams, func(value string) ([]string, error) {
			return rewrite.Loki(value, enforced)
		})
	case path == "/loki/api/v1/series":
		if method != http.MethodGet && method != http.MethodPost {
			return rewritePlan{}, errors.New("method not allowed")
		}
		err := s.rewriteManyOrDefault(parameters, "match[]", true, nil, func(value string) ([]string, error) {
			return rewrite.Loki(value, enforced)
		})
		return rewritePlan{}, err
	case path == "/loki/api/v1/labels" || isLokiLabelValuesPath(path):
		if method != http.MethodGet {
			return rewritePlan{}, errors.New("method not allowed")
		}
		return s.rewriteLokiSingle(parameters, "query", false, rewrite.Selectors(enforced), mergeStringData, func(value string) ([]string, error) {
			return rewrite.Loki(value, enforced)
		})
	case path == "/loki/api/v1/index/stats":
		if method != http.MethodGet {
			return rewritePlan{}, errors.New("method not allowed")
		}
		return s.rewriteLokiSingle(parameters, "query", true, nil, mergeLokiIndexStats, func(value string) ([]string, error) {
			return rewrite.Loki(value, enforced)
		})
	case path == "/loki/api/v1/index/volume" || path == "/loki/api/v1/index/volume_range":
		if method != http.MethodGet {
			return rewritePlan{}, errors.New("method not allowed")
		}
		if len(enforced) != 1 {
			return rewritePlan{}, errors.New("loki index volume endpoints are unsupported with OR policies")
		}
		err := s.rewriteSingle(parameters, "query", true, func(value string) (string, error) {
			values, err := rewrite.Loki(value, enforced)
			if err != nil {
				return "", err
			}
			return values[0], nil
		})
		return rewritePlan{}, err
	case path == "/ready" || path == "/loki/api/v1/status/buildinfo":
		if method != http.MethodGet {
			return rewritePlan{}, errors.New("method not allowed")
		}
		return rewritePlan{}, nil
	default:
		return rewritePlan{}, fmt.Errorf("loki endpoint %q is not allowed", path)
	}
}

func (s *Server) rewriteSingle(parameters *requestParameters, name string, required bool, transform func(string) (string, error)) error {
	values, location, exists, err := parameters.values(name)
	if err != nil {
		return err
	}
	if !exists && !required {
		return nil
	}
	value, err := singleValue(values, name, required)
	if err != nil {
		return err
	}
	if len(value) > s.cfg.Server.MaxQueryBytes {
		return fmt.Errorf("parameter %q exceeds %d bytes", name, s.cfg.Server.MaxQueryBytes)
	}
	rewritten, err := transform(value)
	if err != nil {
		return err
	}
	if len(rewritten) > s.cfg.Server.MaxQueryBytes {
		return fmt.Errorf("rewritten parameter %q exceeds %d bytes", name, s.cfg.Server.MaxQueryBytes)
	}
	parameters.replace(name, []string{rewritten}, location)
	return nil
}

func (s *Server) rewriteLokiSingle(parameters *requestParameters, name string, required bool, defaultValues []string, merge fanoutMergeKind, transform func(string) ([]string, error)) (rewritePlan, error) {
	values, location, exists, err := parameters.values(name)
	if err != nil {
		return rewritePlan{}, err
	}
	if !exists {
		if required {
			return rewritePlan{}, fmt.Errorf("parameter %q is required", name)
		}
		if len(defaultValues) == 1 {
			if len(defaultValues[0]) > s.cfg.Server.MaxQueryBytes {
				return rewritePlan{}, fmt.Errorf("rewritten parameter %q exceeds %d bytes", name, s.cfg.Server.MaxQueryBytes)
			}
			parameters.replace(name, defaultValues, location)
			return rewritePlan{}, nil
		}
		return validateFanoutPlan(name, defaultValues, location, merge, s.cfg.Server.MaxQueryBytes)
	}
	value, err := singleValue(values, name, true)
	if err != nil {
		return rewritePlan{}, err
	}
	if len(value) > s.cfg.Server.MaxQueryBytes {
		return rewritePlan{}, fmt.Errorf("parameter %q exceeds %d bytes", name, s.cfg.Server.MaxQueryBytes)
	}
	rewritten, err := transform(value)
	if err != nil {
		return rewritePlan{}, err
	}
	if len(rewritten) == 1 {
		if len(rewritten[0]) > s.cfg.Server.MaxQueryBytes {
			return rewritePlan{}, fmt.Errorf("rewritten parameter %q exceeds %d bytes", name, s.cfg.Server.MaxQueryBytes)
		}
		parameters.replace(name, rewritten, location)
		return rewritePlan{}, nil
	}
	return validateFanoutPlan(name, rewritten, location, merge, s.cfg.Server.MaxQueryBytes)
}

func (s *Server) rewriteManyOrDefault(parameters *requestParameters, name string, required bool, defaultValues []string, transform func(string) ([]string, error)) error {
	values, location, exists, err := parameters.values(name)
	if err != nil {
		return err
	}
	if !exists {
		if required {
			return fmt.Errorf("parameter %q is required", name)
		}
		if len(defaultValues) > maxSelectorParameters {
			return fmt.Errorf("rewritten parameter %q cannot contain more than %d values", name, maxSelectorParameters)
		}
		for _, value := range defaultValues {
			if value == "" {
				return fmt.Errorf("rewritten parameter %q cannot contain empty values", name)
			}
			if len(value) > s.cfg.Server.MaxQueryBytes {
				return fmt.Errorf("rewritten parameter %q exceeds %d bytes", name, s.cfg.Server.MaxQueryBytes)
			}
		}
		parameters.replace(name, defaultValues, location)
		return nil
	}
	if len(values) == 0 {
		return fmt.Errorf("parameter %q cannot be empty", name)
	}
	if len(values) > maxSelectorParameters {
		return fmt.Errorf("parameter %q cannot contain more than %d values", name, maxSelectorParameters)
	}
	rewritten := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			return fmt.Errorf("parameter %q cannot contain empty values", name)
		}
		if len(value) > s.cfg.Server.MaxQueryBytes {
			return fmt.Errorf("parameter %q exceeds %d bytes", name, s.cfg.Server.MaxQueryBytes)
		}
		results, err := transform(value)
		if err != nil {
			return err
		}
		for _, result := range results {
			if len(result) > s.cfg.Server.MaxQueryBytes {
				return fmt.Errorf("rewritten parameter %q exceeds %d bytes", name, s.cfg.Server.MaxQueryBytes)
			}
			rewritten = append(rewritten, result)
			if len(rewritten) > maxSelectorParameters {
				return fmt.Errorf("rewritten parameter %q cannot contain more than %d values", name, maxSelectorParameters)
			}
		}
	}
	parameters.replace(name, rewritten, location)
	return nil
}

func validateFanoutPlan(name string, values []string, location parameterLocation, merge fanoutMergeKind, maxQueryBytes int) (rewritePlan, error) {
	if len(values) == 0 {
		return rewritePlan{}, fmt.Errorf("rewritten parameter %q cannot be empty", name)
	}
	if len(values) > maxSelectorParameters {
		return rewritePlan{}, fmt.Errorf("rewritten parameter %q cannot contain more than %d values", name, maxSelectorParameters)
	}
	for _, value := range values {
		if len(value) > maxQueryBytes {
			return rewritePlan{}, fmt.Errorf("rewritten parameter %q exceeds %d bytes", name, maxQueryBytes)
		}
	}
	return rewritePlan{parameter: name, values: values, location: location, merge: merge}, nil
}

func (s *Server) newReverseProxy(backend string, upstream *url.URL) *httputil.ReverseProxy {
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = s.cfg.Server.RequestTimeout
	proxy.Transport = transport
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
		s.logger.Error("upstream request failed", "backend", backend, "error", err)
		writeError(w, http.StatusBadGateway, "upstream request failed")
	}
	return proxy
}

func isPrometheusLabelValuesPath(path string) bool {
	const prefix = "/api/v1/label/"
	const suffix = "/values"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return false
	}
	name := strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix)
	return name != "" && !strings.Contains(name, "/")
}

func isLokiLabelValuesPath(path string) bool {
	const prefix = "/loki/api/v1/label/"
	const suffix = "/values"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return false
	}
	name := strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix)
	return name != "" && !strings.Contains(name, "/")
}

func writeError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":    "error",
		"errorType": errorType,
		"error":     message,
	})
}
