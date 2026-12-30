#!/usr/bin/env bash
# Runs an old release the way a person does, and waits for the daily background
# check to replace it with the latest one.
# Usage: check-auto-update.sh <release asset, e.g. egrix-linux-x86_64>
set -euo pipefail

seed=0.5.1
home="$(mktemp -d)"
mkdir "$home/bin"
bin="$home/bin/egrix"
config="$home/egrix"
if [ "${RUNNER_OS:-}" = Windows ]; then
  bin="$bin.exe"
  home="$(cygpath -w "$home")"
fi
curl -fsSL --retry 3 -o "$bin" "https://github.com/juninmd/egrix/releases/download/v$seed/$1"
chmod +x "$bin"

# CI=true turns the background check off, so the runner's own value is dropped.
egrix() {
  env -u CI HOME="$home" USERPROFILE="$home" XDG_CONFIG_HOME="$home" "$bin" "$@"
}

start=$SECONDS
output="$(egrix scan 2>&1)" || true
echo "The first run, with its output captured, took $((SECONDS - start))s"
for _ in $(seq 90); do
  version="$("$bin" --version 2>/dev/null || true)"
  [ -n "$version" ] && [ "$version" != "egrix $seed" ] && break
  sleep 1
done
echo "Now at: $version"
if [ -z "$version" ] || [ "$version" = "egrix $seed" ]; then
  echo "::error::the background check did not update egrix"
  echo "$output"
  cat "$config/update.json" || true
  exit 1
fi
sleep 2
output="$(egrix scan 2>&1)" || true
grep "automatically updated to" <<<"$output"
