.PHONY: fmt vet test race cover build build-arm64

VERSION := $(shell tr -d '[:space:]' < VERSION)
COMMIT := $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
CHANNEL := $(shell sh scripts/semver.sh channel $(VERSION))
LDFLAGS := -X hardenora/internal/version.Version=$(VERSION) -X hardenora/internal/version.Commit=$(COMMIT) -X hardenora/internal/version.Channel=$(CHANNEL)

fmt:
	gofmt -w ./cmd ./internal

vet:
	go vet ./...

test:
	go test ./...

race:
	go test -race ./...

cover:
	go test -count=1 -coverpkg=./... -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -n 1

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "$(LDFLAGS)" -o bin/hardenora ./cmd/hardenora

build-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags "$(LDFLAGS)" -o bin/hardenora-linux-arm64 ./cmd/hardenora
