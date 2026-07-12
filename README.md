# LGTM Scope Gateway

[![CI](https://github.com/zyno-io/lgtm-scope-gateway/actions/workflows/ci.yaml/badge.svg)](https://github.com/zyno-io/lgtm-scope-gateway/actions/workflows/ci.yaml)
[![CodeQL](https://github.com/zyno-io/lgtm-scope-gateway/actions/workflows/codeql.yaml/badge.svg)](https://github.com/zyno-io/lgtm-scope-gateway/actions/workflows/codeql.yaml)
[![License: AGPL v3+](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)](LICENSE)

LGTM Scope Gateway is a fail-closed, read-only reverse proxy that enforces
label-based access policies on Grafana Loki and Grafana Mimir queries.

It is intended for a shared Grafana OSS installation where trusted users have
direct datasources in an internal Grafana organization and external users share
a read-only organization whose datasources point through this gateway.

## How it works

1. Grafana authenticates to the gateway with a shared secret header.
2. Grafana's datasource proxy sends the authenticated username in
   `X-Grafana-User`.
3. The gateway resolves that exact principal to a configured scope.
4. Each scope is an OR-list of selectors. Matchers within a selector are ANDed,
   and the resulting policy is applied to every PromQL or LogQL selector.
5. Only explicitly supported read endpoints are forwarded.

An unknown principal, missing header, invalid query, unsupported endpoint, or
invalid configuration is denied.

For example:

```yaml
globals: '{environment="production"}'

principals:
  alice@example.com: acme

scopes:
  acme:
    - '{cluster="customer-cluster",namespace=~"^c-acme(?:-nonprod)?$"}'
    - '{service_name="scribe",appId=~"^com[.]example[.]app(?:-staging)?$"}'
```

Each array item is one allowed selector branch. Array items are ORed; matchers
inside one `{...}` selector are ANDed. `globals` is optional and is ANDed into
every branch. When branches target different clusters, put the cluster matcher
inside the applicable branch instead of making it global.

The PromQL query:

```promql
sum(rate(http_requests_total[5m]))
```

is sent upstream as:

```promql
sum(
  rate(http_requests_total{
    environment="production",
    cluster="customer-cluster",
    namespace=~"^c-acme(?:-nonprod)?$"
  }[5m])
  or
  rate(http_requests_total{
    environment="production",
    service_name="scribe",
    appId=~"^com[.]example[.]app(?:-staging)?$"
  }[5m])
)
```

The actual rewrite keeps the aggregation outside the union so aggregations are
computed over all allowed series. Existing matchers are retained, so a user can
narrow a query but cannot broaden the configured policy. Raw Loki log queries
are executed once per branch and merged with duplicate entries removed.

Selector-free constant expressions are forwarded unchanged because they cannot
read series or streams. Grafana uses these expressions for datasource health
checks.

## Configuration

Copy [`config.example.yaml`](config.example.yaml) and set the gateway token:

```sh
export LGTM_GATEWAY_TOKEN="$(openssl rand -hex 32)"
go run ./cmd/lgtm-scope-gateway -config.file=config.yaml
```

Published container images are available from
`ghcr.io/zyno-io/lgtm-scope-gateway`. The `main` tag tracks the default branch;
version tags and `latest` are published when a `v*` Git tag is pushed.

Configuration is strict: unknown YAML fields, duplicate matcher labels or
selectors, more than eight branches, a scope branch that redefines a global
label, invalid regular expressions, missing principals, and secrets shorter
than 32 bytes prevent startup.

Requests also have bounded body and query sizes, a timeout, and a per-scope
concurrency limit. The concurrency limit is shared by all principals mapped to
the same scope so one customer cannot monopolize the upstream query workers.

Supported enforcement operators are `=` and `=~`. Equality values cannot be
empty, and regular expressions cannot match an empty value. This guarantees
that data without the protected label cannot pass an enforced matcher.
Principals are case-sensitive exact matches because the value is a Grafana
username, not a free-form email address.

Configuration is loaded at startup. Restart the process after changing
principals, scopes, upstreams, or the shared token. The Kubernetes example is
annotated for automatic restart when Stakater Reloader is installed.

## Grafana

Enable user forwarding:

```yaml
grafana.ini:
  dataproxy:
    send_user_header: true
```

Provision the external organization's datasources through the gateway:

```yaml
datasources:
  - name: Loki
    uid: loki
    orgId: 1
    type: loki
    access: proxy
    url: http://lgtm-scope-gateway:8080/loki
    jsonData:
      httpHeaderName1: X-LGTM-Gateway-Token
    secureJsonData:
      httpHeaderValue1: ${LGTM_GATEWAY_TOKEN}

  - name: Mimir
    uid: prom
    orgId: 1
    type: prometheus
    access: proxy
    url: http://lgtm-scope-gateway:8080/mimir
    jsonData:
      httpHeaderName1: X-LGTM-Gateway-Token
    secureJsonData:
      httpHeaderValue1: ${LGTM_GATEWAY_TOKEN}
```

Inject the same Kubernetes Secret into both Grafana (for datasource
provisioning) and the gateway. Do not commit the expanded token to Git.

The leading `/loki` and `/mimir` segments select a backend and are stripped
before proxying. Loki's datasource adds its own `/loki/api/v1/...` path.

The gateway must not be internet-facing. Restrict it to Grafana with Kubernetes
NetworkPolicy or equivalent firewall rules. The shared token proves the request
came through the configured datasource; `X-Grafana-User` selects the scope.

Strip any client-supplied `X-Grafana-User` at the ingress in front of Grafana.
The gateway removes both authentication headers before forwarding upstream.
It also strips cookies, authorization headers, Grafana organization headers,
and `X-Scope-OrgID` so callers cannot influence an upstream backend tenant.

## Allowed APIs

The allowlist is intentionally small.

Mimir:

- instant, range, and exemplar queries;
- series discovery;
- label-name and label-value discovery;
- build information.

Loki:

- instant and range queries;
- series discovery;
- label-name and label-value discovery;
- index statistics and volume queries;
- readiness and build information.

For scopes with multiple selector branches, raw log queries and label discovery
are fanned out and merged within a 64 MiB response budget. Loki index statistics
and volume endpoints are denied for multi-branch scopes because summing branch
responses would double-count streams that match more than one branch.
`absent_over_time` is also denied for multi-branch PromQL and LogQL policies;
branch-wise absence is not equivalent to absence across the allowed union.

Writes, remote read, rules, alerts, configuration, administration, profiling,
live tail, detected fields, patterns, and unknown endpoints are denied. Features
can be added only after their request or response can be scoped safely.

## Operational endpoints

- `GET /healthz`
- `GET /readyz`
- `GET /metrics`

Query text is deliberately excluded from logs. Audit logs include identity,
resolved scope, backend, endpoint, response status, and duration.

## Development

This project requires Go 1.26.5 or newer. The selected Loki parser release
requires the Go 1.26 series.

```sh
make test
make vet
make staticcheck
make vulncheck
make actionlint
make build
```

## License

LGTM Scope Gateway is licensed under the GNU Affero General Public License,
version 3 or later. The AGPL license is intentional because the gateway embeds
Loki's LogQL parser.
