.PHONY: build test test-unit chaos bench up down demo fmt lint

export RELAY_TEST_DATABASE_URL ?= postgres://relay:relay@localhost:5433/relay?sslmode=disable

build:
	go build -o bin/ ./cmd/...

fmt:
	gofmt -w .

lint:
	go vet ./... && go run honnef.co/go/tools/cmd/staticcheck@latest ./...

test-unit:          ## no database needed
	RELAY_TEST_DATABASE_URL= go test ./...

test:               ## needs Postgres (make up)
	go test -race -count=1 ./...

chaos:              ## kill -9 and network partition test
	go test -tags chaos -count=1 -timeout 15m -v ./test/chaos

bench:              ## load benchmark; see bench/README.md
	./bench/run.sh

up:
	docker compose up -d --build

down:
	docker compose down -v

demo:
	./scripts/demo.sh
