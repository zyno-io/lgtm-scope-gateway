# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.27.1-bookworm AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build \
    -trimpath \
    -ldflags="-s -w -X github.com/zyno-io/lgtm-scope-gateway/internal/version.Version=${VERSION} -X github.com/zyno-io/lgtm-scope-gateway/internal/version.Commit=${COMMIT} -X github.com/zyno-io/lgtm-scope-gateway/internal/version.Date=${BUILD_DATE}" \
    -o /out/lgtm-scope-gateway \
    ./cmd/lgtm-scope-gateway

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.source="https://github.com/zyno-io/lgtm-scope-gateway" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"
COPY --from=build /out/lgtm-scope-gateway /usr/local/bin/lgtm-scope-gateway
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/lgtm-scope-gateway"]
CMD ["-config.file=/etc/lgtm-scope-gateway/config.yaml"]
