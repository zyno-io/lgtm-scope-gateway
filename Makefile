.PHONY: build test vet staticcheck vulncheck actionlint fmt-check

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/lgtm-scope-gateway ./cmd/lgtm-scope-gateway

test:
	go test -race -coverprofile=coverage.out ./...

vet:
	go vet ./...

staticcheck:
	go tool staticcheck ./...

vulncheck:
	go tool govulncheck ./...

actionlint:
	go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12

fmt-check:
	test -z "$$(gofmt -l .)"
