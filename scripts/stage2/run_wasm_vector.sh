#!/bin/sh
set -eu

cd "$(dirname "$0")/../.."
cargo build --release -p protocol-reference --target wasm32-unknown-unknown

server_dir=$(mktemp -d /tmp/eticket-stage2-wasm.XXXXXX)
profile_dir=$(mktemp -d /tmp/eticket-stage2-chrome.XXXXXX)
server_pid=
cleanup() {
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null || true
    fi
    rm -rf "$server_dir" "$profile_dir"
}
trap cleanup EXIT INT TERM

cp scripts/stage2/wasm_vector.html "$server_dir/"
base64 < target/wasm32-unknown-unknown/release/protocol_reference.wasm \
    > "$server_dir/reference_vector.wasm.b64"

python3 -m http.server 18732 --bind 127.0.0.1 --directory "$server_dir" >/dev/null 2>&1 &
server_pid=$!
sleep 0.2

"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
    --headless=new \
    --disable-gpu \
    --no-first-run \
    --no-default-browser-check \
    --user-data-dir="$profile_dir" \
    --dump-dom \
    http://127.0.0.1:18732/wasm_vector.html 2>/dev/null |
python3 -c '
import html
import json
import re
import sys

document = sys.stdin.read()
match = re.search(r"<pre id=\"result\">(.*?)</pre>", document, re.DOTALL)
if not match:
    raise SystemExit("browser result element missing")
value = html.unescape(match.group(1))
if value == "running" or value.startswith("ERROR:"):
    raise SystemExit(value)
json.loads(value)
print(value)
'
