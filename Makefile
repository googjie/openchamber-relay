.PHONY: test release build
build:
	mkdir -p dist
	CGO_ENABLED=0 go build -trimpath -o dist/oc-relay .
test:
	go mod verify
	go vet ./...
	go test ./...
	sh scripts/test-provision.sh
release:
	sh scripts/release.sh
