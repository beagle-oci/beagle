#!/bin/sh
# Records docs/demo.gif from docs/demo.tape with vhs.
#
# Starts its own in-memory registry on :5055 and seeds it, so the recording
# doesn't depend on (or disturb) a registry from `make registry` on :5050.
# The demo keys and contexts go to bin/demo-gif/, next to an empty Docker
# config so no local credentials are consulted. Run it with `make demo-gif`.
set -eu

cd "$(dirname "$0")/.."

if ! command -v vhs >/dev/null 2>&1; then
	echo "vhs not found: brew install vhs (or see https://github.com/charmbracelet/vhs)" >&2
	exit 1
fi

port=5055
if curl -s -o /dev/null "http://127.0.0.1:$port/"; then
	echo "port $port is in use; the demo needs its own empty registry there" >&2
	exit 1
fi

version=$(git describe --tags --abbrev=0 2>/dev/null || echo dev)
go build -ldflags "-s -w -X main.version=$version" -o bin/beagle ./cmd/beagle
GOBIN="$PWD/bin" go install "${OLAREG:-github.com/olareg/olareg/cmd/olareg@v0.2.2}"

bin/olareg serve --addr 127.0.0.1 --port "$port" --store-type mem >/dev/null 2>&1 &
registry=$!
trap 'kill "$registry" 2>/dev/null' EXIT
trap 'exit 130' INT TERM
i=0
until curl -fsS "http://127.0.0.1:$port/v2/" >/dev/null 2>&1; do
	i=$((i + 1))
	if [ "$i" -gt 100 ]; then
		echo "registry on :$port did not start" >&2
		exit 1
	fi
	sleep 0.1
done

rm -rf bin/demo-gif
mkdir -p bin/demo-gif
echo '{}' >bin/demo-gif/config.json
go run ./hack/seed \
	--trusted-root bin/demo-gif/demo-trusted-root.json \
	--public-key bin/demo-gif/demo-cosign.pub \
	--config bin/demo-gif/config.yaml \
	"localhost:$port"

vhs docs/demo.tape
