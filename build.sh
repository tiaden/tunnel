#!/bin/sh

go generate ./...

env GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "-s -w" -o build/linux-amd64/tunnel-client ./client
env GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "-s -w" -o build/macos-amd64/tunnel-client ./client
env GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "-s -w" -o build/windows-amd64/tunnel-client.exe ./client
env GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "-s -w" -o build/linux-amd64/tunnel-server ./server
env GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "-s -w" -o build/macos-amd64/tunnel-server ./server
