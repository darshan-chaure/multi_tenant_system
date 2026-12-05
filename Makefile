.PHONY: deps run test test-integration up down
deps:
	go mod tidy
run: deps
	go run ./cmd/server
test: deps
	go test ./...
test-integration: deps
	TEST_DATABASE_URL="$${TEST_DATABASE_URL:-postgres://postgres:postgres@localhost:5432/mts_test?sslmode=disable}" go test -tags=integration -count=1 -v ./tests/integration/...
up:
	docker compose up --build
down:
	docker compose down
