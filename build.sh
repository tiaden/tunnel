#!/bin/sh
set -e

# For this machine only: the files of a release are built by .github/workflows/build.yml.
go generate ./...

# GOEXE is ".exe" on Windows and empty elsewhere.
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "build/tunnel-client$(go env GOEXE)" ./client
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "build/tunnel-server$(go env GOEXE)" ./server
