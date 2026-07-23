export GO_VERSION=1.25.11
export TARGETARCH=amd64          # change to arm64 to test the other arch

# This is the exact command the Dockerfile runs
curl -LO "https://dl.google.com/go/go${GO_VERSION}.linux-${TARGETARCH}.tar.gz"

# Quick sanity checks
ls -lh go${GO_VERSION}.linux-${TARGETARCH}.tar.gz   # should be ~55-57 MB
file go${GO_VERSION}.linux-${TARGETARCH}.tar.gz     # should say "gzip compressed data"
sha256sum go${GO_VERSION}.linux-${TARGETARCH}.tar.gz
