#!/bin/sh
# Installs the latest egrix release on Linux or macOS:
#   curl -fsSL https://raw.githubusercontent.com/juninmd/egrix/main/install.sh | sh
# The binary goes to ~/.local/bin, or to $EGRIX_INSTALL_DIR when it is set.
set -eu

fail() {
    echo "egrix install: $*" >&2
    exit 1
}

fetch() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --retry 3 -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$2" "$1"
    else
        fail "curl or wget is needed"
    fi || fail "cannot download $1"
}

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1"
    else
        fail "sha256sum or shasum is needed"
    fi | cut -d' ' -f1
}

# Everything runs from here, so a download cut short runs nothing.
main() {
    case "$(uname -s)" in
        Linux) os=linux ;;
        Darwin) os=macos ;;
        *) fail "no binary for $(uname -s); use: cargo install --locked egrix" ;;
    esac
    case "$(uname -m)" in
        x86_64 | amd64) arch=x86_64 ;;
        aarch64 | arm64) arch=aarch64 ;;
        *) fail "no binary for $(uname -m); use: cargo install --locked egrix" ;;
    esac
    asset="egrix-$os-$arch"
    base=https://github.com/juninmd/egrix/releases/latest/download
    dir="${EGRIX_INSTALL_DIR:-$HOME/.local/bin}"

    mkdir -p "$dir"
    tmp="$(mktemp -d "$dir/.egrix-install.XXXXXX")"
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM

    echo "Downloading $asset"
    fetch "$base/$asset" "$tmp/egrix"
    fetch "$base/sha256sums.txt" "$tmp/sums"
    want="$(awk -v name="$asset" '$2 == name { print $1 }' "$tmp/sums")"
    [ -n "$want" ] || fail "sha256sums.txt has no entry for $asset"
    [ "$(sha256 "$tmp/egrix")" = "$want" ] || fail "SHA-256 mismatch for $asset; nothing was installed"

    chmod 755 "$tmp/egrix"
    version="$("$tmp/egrix" --version)" || fail "the binary does not run on this system; use: cargo install --locked egrix"
    mv -f "$tmp/egrix" "$dir/egrix"
    echo "Installed $version to $dir/egrix"

    found="$(command -v egrix || true)"
    if [ -z "$found" ]; then
        echo "$dir is not on your PATH. Add this line to your shell profile:"
        echo "  export PATH=\"$dir:\$PATH\""
    elif [ "$found" != "$dir/egrix" ]; then
        echo "Note: \`egrix\` still runs $found, which comes first on your PATH."
    fi
}

main
