#!/usr/bin/env bash
# Install GoOneShot from GitHub Releases.
#
#   curl -fsSL https://raw.githubusercontent.com/GvozdevAD/GoOneShot/main/install.sh | sudo bash
#   sudo ./install.sh         # latest
#   sudo ./install.sh 0.1.0   # pin version
#
# Downloads oneshot-linux-{amd64,arm64}, installs under /usr/local/bin as
# oneshot-<tag>, and creates a symlink named gooneshot.

set -euo pipefail

REPO="${REPO:-GvozdevAD/GoOneShot}"
ASSET_PREFIX="oneshot"
LINK_NAME="gooneshot"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
VERSION="${1:-latest}"

need_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "Run as root (sudo)." >&2
    exit 1
  fi
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64)  echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      echo "Unsupported arch: $(uname -m) (need amd64 or arm64)" >&2
      exit 1
      ;;
  esac
}

install_deps() {
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      wpasupplicant iw wget ca-certificates
    apt-get install -y --no-install-recommends pixiewps 2>/dev/null || \
      echo "WARN: pixiewps not in apt — install it manually." >&2
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache wpa_supplicant iw wget ca-certificates
    apk add --no-cache pixiewps 2>/dev/null || \
      echo "WARN: pixiewps not in apk — install it manually." >&2
  else
    echo "WARN: unknown package manager — install wpasupplicant, iw, wget, pixiewps yourself." >&2
  fi
}

# Prints: <tag> <asset-url>
resolve_asset() {
  local arch="$1" api json tag url
  if [[ "${VERSION}" == "latest" ]]; then
    api="https://api.github.com/repos/${REPO}/releases/latest"
  else
    api="https://api.github.com/repos/${REPO}/releases/tags/${VERSION}"
  fi

  json="$(wget -qO- --header='Accept: application/vnd.github+json' "${api}")" || {
    echo "Failed to fetch release metadata from ${api}" >&2
    exit 1
  }
  tag="$(printf '%s\n' "${json}" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)"
  if [[ -z "${tag}" ]]; then
    echo "Could not resolve release tag for VERSION=${VERSION}" >&2
    exit 1
  fi

  url="https://github.com/${REPO}/releases/download/${tag}/${ASSET_PREFIX}-linux-${arch}"
  printf '%s %s\n' "${tag}" "${url}"
}

main() {
  need_root
  if [[ "$(uname -s)" != "Linux" ]]; then
    echo "Linux only." >&2
    exit 1
  fi

  install_deps

  local arch tag url tmp dest link
  arch="$(detect_arch)"
  read -r tag url <<<"$(resolve_asset "${arch}")"

  tmp="$(mktemp)"
  dest="${INSTALL_DIR}/${ASSET_PREFIX}-${tag}"
  link="${INSTALL_DIR}/${LINK_NAME}"

  echo "Downloading ${ASSET_PREFIX} ${tag} (linux-${arch})…"
  if ! wget -qO "${tmp}" "${url}"; then
    rm -f "${tmp}"
    echo "Download failed: ${url}" >&2
    exit 1
  fi

  install -m 0755 "${tmp}" "${dest}"
  rm -f "${tmp}"
  ln -sfn "${dest}" "${link}"

  echo "Installed: ${dest}"
  echo "Symlink:   ${link} -> ${dest}"
  if "${link}" version >/dev/null 2>&1; then
    echo "Version:   $("${link}" version)"
  fi
  echo "Done. Example: sudo ${LINK_NAME} -i wlan0 -A -l -w"
}

main "$@"
