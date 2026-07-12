package gateway

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/zyno-io/lgtm-scope-gateway/internal/config"
)

type capturedRequest struct {
	path    string
	query   url.Values
	form    url.Values
	headers http.Header
}

func TestMimirQueryIsScopedAndSensitiveHeadersAreRemoved(t *testing.T) {
	gateway, captures := newTestGateway(t)
	request := httptest.NewRequest(http.MethodGet, "/mimir/api/v1/query?query=up", nil)
	authorizeRequest(request, "alice@example.com")
	request.Header.Set("Authorization", "Bearer must-not-leak")
	request.Header.Set("Cookie", "session=must-not-leak")
	request.Header.Set("Proxy-Authorization", "must-not-leak")
	request.Header.Set("X-Grafana-Org-Id", "1")
	request.Header.Set("X-Grafana-Id", "signed-identity-must-not-leak")
	request.Header.Set("X-Grafana-Referer", "dashboard-must-not-leak")
	request.Header.Set("X-Scope-OrgID", "attacker-controlled")
	response := httptest.NewRecorder()

	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	captured := <-captures
	if captured.path != "/prometheus/api/v1/query" {
		t.Fatalf("upstream path = %q", captured.path)
	}
	query := captured.query.Get("query")
	if !strings.Contains(query, "cluster=\"customer-cluster\"") ||
		!strings.Contains(query, "namespace=~\"^(?:c-acme|c-acme-nonprod)$\"") {
		t.Fatalf("rewritten query = %q", query)
	}
	if captured.headers.Get("X-Grafana-User") != "" || captured.headers.Get("X-LGTM-Gateway-Token") != "" {
		t.Fatalf("sensitive headers reached upstream: %#v", captured.headers)
	}
	for _, header := range strippedUpstreamHeaders {
		if captured.headers.Get(header) != "" {
			t.Fatalf("header %s reached upstream", header)
		}
	}
	for header := range captured.headers {
		if strings.HasPrefix(strings.ToLower(header), "x-grafana-") {
			t.Fatalf("Grafana context header %s reached upstream", header)
		}
	}
	if captured.headers.Get("X-LGTM-Scope") != "acme" {
		t.Fatalf("scope header = %q, want acme", captured.headers.Get("X-LGTM-Scope"))
	}
}

func TestLokiQueryIsScoped(t *testing.T) {
	gateway, captures := newTestGateway(t)
	query := url.Values{
		"query": []string{"{app=\"api\"} |= \"error\""},
		"start": []string{"1"},
		"end":   []string{"2"},
	}
	request := httptest.NewRequest(http.MethodGet, "/loki/loki/api/v1/query_range?"+query.Encode(), nil)
	authorizeRequest(request, "alice@example.com")
	response := httptest.NewRecorder()

	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	captured := <-captures
	if captured.path != "/loki/api/v1/query_range" {
		t.Fatalf("upstream path = %q", captured.path)
	}
	rewritten := captured.query.Get("query")
	if !strings.Contains(rewritten, "cluster=\"customer-cluster\"") ||
		!strings.Contains(rewritten, "namespace=~\"^(?:c-acme|c-acme-nonprod)$\"") {
		t.Fatalf("rewritten query = %q", rewritten)
	}
}

func TestMappedOrganizationTakesPrecedenceOverPrincipal(t *testing.T) {
	gateway, captures := newTestGatewayWithPolicy(t, `
principals:
  admin@example.com: internal
organizations:
  "42": customer
scopes:
  internal:
    - '{cluster="internal"}'
  customer:
    - '{cluster="customer"}'
`, nil)
	request := httptest.NewRequest(http.MethodGet, "/mimir/api/v1/query?query=up", nil)
	authorizeRequest(request, "admin@example.com")
	request.Header.Set("X-Grafana-Org-Id", "42")
	response := httptest.NewRecorder()

	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	captured := <-captures
	query := captured.query.Get("query")
	if !strings.Contains(query, `cluster="customer"`) || strings.Contains(query, `cluster="internal"`) {
		t.Fatalf("rewritten query = %q, want customer organization scope", query)
	}
	if captured.headers.Get("X-Grafana-Org-Id") != "" {
		t.Fatal("Grafana organization header reached upstream")
	}
}

func TestMappedOrganizationDoesNotRequireUserHeader(t *testing.T) {
	gateway, _ := newTestGatewayWithPolicy(t, `
organizations:
  "42": customer
scopes:
  customer:
    - '{cluster="customer"}'
`, nil)
	request := httptest.NewRequest(http.MethodGet, "/mimir/api/v1/query?query=up", nil)
	request.Header.Set("X-LGTM-Gateway-Token", testGatewayToken)
	request.Header.Set("X-Grafana-Org-Id", "42")
	response := httptest.NewRecorder()

	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
}

func TestDuplicateOrganizationHeadersAreDenied(t *testing.T) {
	gateway, _ := newTestGatewayWithPolicy(t, `
organizations:
  "42": customer
scopes:
  customer:
    - '{cluster="customer"}'
`, nil)
	request := httptest.NewRequest(http.MethodGet, "/mimir/api/v1/query?query=up", nil)
	request.Header.Set("X-LGTM-Gateway-Token", testGatewayToken)
	request.Header.Add("X-Grafana-Org-Id", "42")
	request.Header.Add("X-Grafana-Org-Id", "42")
	response := httptest.NewRecorder()

	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.Code)
	}
}

func TestEverySeriesMatcherIsScoped(t *testing.T) {
	gateway, captures := newTestGateway(t)
	query := url.Values{}
	query.Add("match[]", "{job=\"api\"}")
	query.Add("match[]", "{job=\"worker\"}")
	request := httptest.NewRequest(http.MethodGet, "/mimir/api/v1/series?"+query.Encode(), nil)
	authorizeRequest(request, "alice@example.com")
	response := httptest.NewRecorder()

	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	captured := <-captures
	values := captured.query["match[]"]
	if len(values) != 2 {
		t.Fatalf("match[] count = %d, want 2", len(values))
	}
	for _, value := range values {
		if !strings.Contains(value, "cluster=\"customer-cluster\"") ||
			!strings.Contains(value, "namespace=~\"^(?:c-acme|c-acme-nonprod)$\"") {
			t.Fatalf("unscoped match[] = %q", value)
		}
	}
}

func TestExcessiveSelectorParametersAreDenied(t *testing.T) {
	gateway, captures := newTestGateway(t)
	query := url.Values{}
	for i := 0; i <= maxSelectorParameters; i++ {
		query.Add("match[]", fmt.Sprintf("{job=\"job-%d\"}", i))
	}
	request := httptest.NewRequest(http.MethodGet, "/mimir/api/v1/series?"+query.Encode(), nil)
	authorizeRequest(request, "alice@example.com")
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", response.Code)
	}
	select {
	case captured := <-captures:
		t.Fatalf("oversized selector request reached upstream: %#v", captured)
	default:
	}
}

func TestLabelDiscoveryGetsDefaultSelector(t *testing.T) {
	gateway, captures := newTestGateway(t)
	request := httptest.NewRequest(http.MethodGet, "/mimir/api/v1/labels", nil)
	authorizeRequest(request, "alice@example.com")
	response := httptest.NewRecorder()

	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	captured := <-captures
	selector := captured.query.Get("match[]")
	if !strings.Contains(selector, "cluster=\"customer-cluster\"") ||
		!strings.Contains(selector, "namespace=~\"^(?:c-acme|c-acme-nonprod)$\"") {
		t.Fatalf("default selector = %q", selector)
	}
}

func TestORScopeExpandsMimirLabelDiscovery(t *testing.T) {
	gateway, captures := newORTestGateway(t, nil)
	request := httptest.NewRequest(http.MethodGet, "/mimir/api/v1/labels", nil)
	authorizeRequest(request, "alice@example.com")
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	captured := <-captures
	selectors := captured.query["match[]"]
	if len(selectors) != 2 {
		t.Fatalf("match[] count = %d, want 2", len(selectors))
	}
	if !strings.Contains(selectors[0], "cluster=\"customer-cluster\"") || !strings.Contains(selectors[1], "service_name=\"scribe\"") {
		t.Fatalf("expanded selectors = %#v", selectors)
	}
}

func TestORScopeRewritesMimirQueryAsUnion(t *testing.T) {
	gateway, captures := newORTestGateway(t, nil)
	request := httptest.NewRequest(http.MethodGet, "/mimir/api/v1/query?query=sum%28rate%28http_requests_total%5B5m%5D%29%29", nil)
	authorizeRequest(request, "alice@example.com")
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	captured := <-captures
	query := captured.query.Get("query")
	if !strings.Contains(query, "cluster=\"customer-cluster\"") || !strings.Contains(query, "service_name=\"scribe\"") || !strings.Contains(query, " or ") {
		t.Fatalf("rewritten query = %q", query)
	}
}

func TestORScopeFansOutAndMergesLokiLabels(t *testing.T) {
	gateway, captures := newORTestGateway(t, func(w http.ResponseWriter, request *http.Request) {
		query := request.URL.Query().Get("query")
		data := []string{"shared"}
		if strings.Contains(query, "customer-cluster") {
			data = append(data, "cluster", "namespace")
		} else {
			data = append(data, "service_name", "appId")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": data})
	})
	request := httptest.NewRequest(http.MethodGet, "/loki/loki/api/v1/labels", nil)
	authorizeRequest(request, "alice@example.com")
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	for range 2 {
		<-captures
	}
	var payload struct {
		Data []string `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(payload.Data) != "[appId cluster namespace service_name shared]" {
		t.Fatalf("merged labels = %v", payload.Data)
	}
}

func TestORScopeFansOutAndDeduplicatesLokiStreams(t *testing.T) {
	gateway, captures := newORTestGateway(t, func(w http.ResponseWriter, request *http.Request) {
		query := request.URL.Query().Get("query")
		values := [][]string{{"200", "shared"}}
		if strings.Contains(query, "customer-cluster") {
			values = append(values, []string{"300", "cluster"})
		} else {
			values = append(values, []string{"100", "service"})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "streams",
				"result":     []any{map[string]any{"stream": map[string]string{"app": "api"}, "values": values}},
			},
		})
	})
	request := httptest.NewRequest(http.MethodGet, "/loki/loki/api/v1/query_range?query=%7Bapp%3D%22api%22%7D&direction=backward&limit=3", nil)
	authorizeRequest(request, "alice@example.com")
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	for range 2 {
		<-captures
	}
	var payload struct {
		Data struct {
			Result []struct {
				Values [][]string `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Data.Result) != 1 || fmt.Sprint(payload.Data.Result[0].Values) != "[[300 cluster] [200 shared] [100 service]]" {
		t.Fatalf("merged streams = %#v", payload.Data.Result)
	}
}

func TestORScopePreservesLokiCategorizedLabelsEncoding(t *testing.T) {
	gateway, captures := newORTestGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType":    "streams",
				"encodingFlags": []string{"categorize-labels"},
				"result": []any{
					map[string]any{
						"stream": map[string]string{"app": "api"},
						"values": []any{
							[]any{"100", "line", map[string]any{
								"structuredMetadata": map[string]string{"trace_id": "abc"},
							}},
						},
					},
				},
			},
		})
	})
	request := httptest.NewRequest(http.MethodGet, "/loki/loki/api/v1/query_range?query=%7Bapp%3D%22api%22%7D", nil)
	request.Header.Set("X-Loki-Response-Encoding-Flags", "categorize-labels")
	authorizeRequest(request, "alice@example.com")
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	for range 2 {
		<-captures
	}
	var payload struct {
		Data struct {
			EncodingFlags []string `json:"encodingFlags"`
			Result        []struct {
				Values [][]json.RawMessage `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(payload.Data.EncodingFlags) != "[categorize-labels]" {
		t.Fatalf("encoding flags = %v", payload.Data.EncodingFlags)
	}
	if len(payload.Data.Result) != 1 || len(payload.Data.Result[0].Values) != 1 || len(payload.Data.Result[0].Values[0]) != 3 {
		t.Fatalf("categorized stream entry was not preserved: %#v", payload.Data.Result)
	}
}

func TestORScopeFansOutPostLokiQuery(t *testing.T) {
	gateway, captures := newORTestGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"streams","result":[]}}`))
	})
	form := url.Values{"query": []string{"{app=\"api\"}"}}
	request := httptest.NewRequest(http.MethodPost, "/loki/loki/api/v1/query_range", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	authorizeRequest(request, "alice@example.com")
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	for range 2 {
		captured := <-captures
		if captured.form.Get("query") == "" {
			t.Fatal("fanout POST did not contain a form query")
		}
	}
}

func TestORScopeFansOutAndMergesLokiIndexStatistics(t *testing.T) {
	gateway, captures := newORTestGateway(t, func(w http.ResponseWriter, request *http.Request) {
		if strings.Contains(request.URL.Query().Get("query"), "customer-cluster") {
			_, _ = w.Write([]byte(`{"streams":2,"chunks":3,"bytes":5,"entries":7}`))
			return
		}
		_, _ = w.Write([]byte(`{"streams":11,"chunks":13,"bytes":17,"entries":19}`))
	})
	request := httptest.NewRequest(http.MethodGet, "/loki/loki/api/v1/index/stats?query=%7Bapp%3D%22api%22%7D", nil)
	authorizeRequest(request, "alice@example.com")
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	for range 2 {
		<-captures
	}
	var payload lokiIndexStats
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload != (lokiIndexStats{Streams: 13, Chunks: 16, Bytes: 22, Entries: 26}) {
		t.Fatalf("merged statistics = %#v", payload)
	}
}

func TestPostFormQueryIsScoped(t *testing.T) {
	gateway, captures := newTestGateway(t)
	form := url.Values{"query": []string{"rate(http_requests_total[5m])"}}
	request := httptest.NewRequest(http.MethodPost, "/mimir/api/v1/query", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	authorizeRequest(request, "alice@example.com")
	response := httptest.NewRecorder()

	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	captured := <-captures
	query := captured.form.Get("query")
	if !strings.Contains(query, "cluster=\"customer-cluster\"") {
		t.Fatalf("rewritten form query = %q", query)
	}
}

func TestUnknownPrincipalIsDeniedWithoutCallingUpstream(t *testing.T) {
	gateway, captures := newTestGateway(t)
	request := httptest.NewRequest(http.MethodGet, "/mimir/api/v1/query?query=up", nil)
	authorizeRequest(request, "unknown@example.com")
	response := httptest.NewRecorder()

	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.Code)
	}
	select {
	case captured := <-captures:
		t.Fatalf("denied request reached upstream: %#v", captured)
	default:
	}
}

func TestMissingOrInvalidGatewayTokenIsDenied(t *testing.T) {
	for _, token := range []string{"", "wrong-token"} {
		t.Run(token, func(t *testing.T) {
			gateway, captures := newTestGateway(t)
			request := httptest.NewRequest(http.MethodGet, "/mimir/api/v1/query?query=up", nil)
			request.Header.Set("X-Grafana-User", "alice@example.com")
			if token != "" {
				request.Header.Set("X-LGTM-Gateway-Token", token)
			}
			response := httptest.NewRecorder()
			gateway.ServeHTTP(response, request)
			if response.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", response.Code)
			}
			select {
			case captured := <-captures:
				t.Fatalf("denied request reached upstream: %#v", captured)
			default:
			}
		})
	}
}

func TestDuplicateQueryLocationsAreDenied(t *testing.T) {
	gateway, captures := newTestGateway(t)
	form := url.Values{"query": []string{"up"}}
	request := httptest.NewRequest(http.MethodPost, "/mimir/api/v1/query?query=up", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	authorizeRequest(request, "alice@example.com")
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", response.Code)
	}
	select {
	case captured := <-captures:
		t.Fatalf("ambiguous request reached upstream: %#v", captured)
	default:
	}
}

func TestWriteAndUnknownEndpointsAreDenied(t *testing.T) {
	gateway, captures := newTestGateway(t)
	request := httptest.NewRequest(http.MethodPost, "/loki/loki/api/v1/push", strings.NewReader("{}"))
	request.Header.Set("Content-Type", "application/json")
	authorizeRequest(request, "alice@example.com")
	response := httptest.NewRecorder()

	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", response.Code)
	}
	select {
	case captured := <-captures:
		t.Fatalf("write request reached upstream: %#v", captured)
	default:
	}
}

func TestMetricsEndpointDoesNotRequireAuthentication(t *testing.T) {
	gateway, _ := newTestGateway(t)
	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	if !strings.Contains(response.Body.String(), "lgtm_scope_gateway_requests_total") {
		t.Fatalf("metrics response did not contain gateway metrics")
	}
}

func TestScopeConcurrencyLimitFailsClosed(t *testing.T) {
	server := &Server{scopeLimits: map[string]chan struct{}{
		"acme": make(chan struct{}, 1),
	}}
	if !server.acquireScope("acme") {
		t.Fatal("first request did not acquire scope capacity")
	}
	if server.acquireScope("acme") {
		t.Fatal("request acquired capacity beyond the scope limit")
	}
	if server.acquireScope("missing") {
		t.Fatal("unknown scope acquired capacity")
	}
	server.releaseScope("acme")
	if !server.acquireScope("acme") {
		t.Fatal("released scope capacity could not be reacquired")
	}
}

func newTestGateway(t *testing.T) (http.Handler, <-chan capturedRequest) {
	return newTestGatewayWithPolicy(t, `
globals:
  matchers:
    - label: cluster
      operator: "="
      value: customer-cluster
principals:
  alice@example.com: acme
scopes:
  acme:
    matchers:
      - label: namespace
        operator: "=~"
        value: "^(?:c-acme|c-acme-nonprod)$"
`, nil)
}

func newORTestGateway(t *testing.T, responder http.HandlerFunc) (http.Handler, <-chan capturedRequest) {
	return newTestGatewayWithPolicy(t, `
principals:
  alice@example.com: acme
scopes:
  acme:
    - '{cluster="customer-cluster",namespace=~"^c-acme(?:-staging)?$"}'
    - '{service_name="scribe",appId=~"^com[.]example[.]app(?:-staging)?$"}'
`, responder)
}

func newTestGatewayWithPolicy(t *testing.T, policy string, responder http.HandlerFunc) (http.Handler, <-chan capturedRequest) {
	t.Helper()
	captures := make(chan capturedRequest, 10)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		_ = request.ParseForm()
		captures <- capturedRequest{
			path:    request.URL.Path,
			query:   request.URL.Query(),
			form:    request.PostForm,
			headers: request.Header.Clone(),
		}
		if responder != nil {
			responder(w, request)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":[]}`))
	}))
	t.Cleanup(upstream.Close)
	t.Setenv("TEST_GATEWAY_TOKEN", testGatewayToken)

	contents := fmt.Sprintf(`
authentication:
  token_env: TEST_GATEWAY_TOKEN
backends:
  loki:
    upstream: %s
  mimir:
    upstream: %s/prometheus
%s
`, upstream.URL, upstream.URL, policy)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	registry := prometheus.NewRegistry()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := New(cfg, logger, registry, registry)
	if err != nil {
		t.Fatal(err)
	}
	return server.Handler(), captures
}

func authorizeRequest(request *http.Request, identity string) {
	request.Header.Set("X-LGTM-Gateway-Token", testGatewayToken)
	request.Header.Set("X-Grafana-User", identity)
}

const testGatewayToken = "0123456789abcdef0123456789abcdef"
