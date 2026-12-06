#!/bin/sh
# Regenerate docs/screenshots from a fresh synthetic HOME.
# Needs: cargo, python3, node, ffmpeg and Playwright's Chromium.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
# A fixed path, so the paths shown in the transcript view read cleanly.
home=/tmp/home/dev
rm -rf "$home" && mkdir -p "$home"
trap 'rm -rf "$home"' EXIT
(cd "$root" && cargo build --release --locked)
(cd "$here" && npm install --silent)
python3 -I "$here/fixture.py" "$home" >/dev/null
node "$here/capture.mjs" "$root/target/release/egrix" "$home" "$here/.."
