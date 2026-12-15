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

# Progress goes to stderr so command-substitutions ($(…)) stay clean.
step()  { printf '==> %s\n' "$*" >&2; }
ok()    { printf '  ok   %s\n' "$*" >&2; }
need()  { printf '  need %s\n' "$*" >&2; }
info()  { printf '  %s\n' "$*" >&2; }
warn()  { printf 'WARN: %s\n' "$*" >&2; }
die()   { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

need_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    die "Run as root (sudo)."
  fi
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64)  echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      die "Unsupported arch: $(uname -m) (need amd64 or arm64)"
      ;;
  esac
}

# True if an apt/dpkg package is already installed.
apt_pkg_ok() {
  dpkg -s "$1" >/dev/null 2>&1
}

install_deps() {
  step "Checking dependencies"

  if command -v apt-get >/dev/null 2>&1; then
    local missing=() pkg did_update=0
    for pkg in wpasupplicant iw wget ca-certificates; do
      if apt_pkg_ok "${pkg}"; then
        ok "${pkg}"
      else
        need "${pkg}"
        missing+=("${pkg}")
      fi
    done

    if ((${#missing[@]} > 0)); then
      step "apt-get update"
      apt-get update
      did_update=1
      step "apt-get install ${missing[*]}"
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}"
    else
      step "Required apt packages already present (skip update)"
    fi

    if command -v pixiewps >/dev/null 2>&1 || apt_pkg_ok pixiewps; then
      ok "pixiewps"
    else
      if [[ "${did_update}" -eq 0 ]]; then
        step "apt-get update (for pixiewps)"
        apt-get update
      fi
      step "apt-get install pixiewps (optional)"
      if ! DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends pixiewps; then
        warn "pixiewps not in apt — install it manually"
      fi
    fi
  elif command -v apk >/dev/null 2>&1; then
    local apk_missing=() pkg
    for pkg in wpa_supplicant iw wget ca-certificates; do
      if apk info -e "${pkg}" >/dev/null 2>&1; then
        ok "${pkg}"
      else
        need "${pkg}"
        apk_missing+=("${pkg}")
      fi
    done
    if ((${#apk_missing[@]} > 0)); then
      step "apk add ${apk_missing[*]}"
      apk add --no-cache "${apk_missing[@]}"
    else
      step "Required apk packages already present"
    fi
    if command -v pixiewps >/dev/null 2>&1 || apk info -e pixiewps >/dev/null 2>&1; then
      ok "pixiewps"
    else
      step "apk add pixiewps (optional)"
      apk add --no-cache pixiewps 2>/dev/null || \
        warn "pixiewps not in apk — install it manually"
    fi
  else
    warn "unknown package manager — install wpasupplicant, iw, wget, pixiewps yourself"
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

  step "Resolving release (${VERSION})"
  info "GET ${api}"
  json="$(wget -qO- --header='Accept: application/vnd.github+json' "${api}")" || \
    die "Failed to fetch release metadata from ${api}"

  tag="$(printf '%s\n' "${json}" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)"
  if [[ -z "${tag}" ]]; then
    die "Could not resolve release tag for VERSION=${VERSION}"
  fi
  info "tag ${tag}"

  url="https://github.com/${REPO}/releases/download/${tag}/${ASSET_PREFIX}-linux-${arch}"
  printf '%s %s\n' "${tag}" "${url}"
}

download() {
  local url="$1" out="$2"
  # Progress bar when stdout is a TTY; quiet otherwise (e.g. piped logs).
  if [[ -t 1 ]]; then
    wget --show-progress -qO "${out}" "${url}"
  else
    wget -qO "${out}" "${url}"
  fi
}

# Ensure the file is an ELF for the requested Go arch (amd64/arm64).
verify_elf() {
  local path="$1" want_arch="$2"
  local magic em_hex want_em label
  magic="$(od -An -N4 -tx1 "${path}" | tr -d ' \n')"
  if [[ "${magic}" != "7f454c46" ]]; then
    die "Downloaded file is not an ELF binary (got HTML/text?). Check the release asset."
  fi
  # e_machine at offset 18 (ELF64 little-endian): 3e00 = x86-64, b700 = AArch64
  em_hex="$(od -An -N2 -j18 -tx1 "${path}" | tr -d ' \n')"
  case "${want_arch}" in
    amd64) want_em="3e00"; label="x86-64" ;;
    arm64) want_em="b700"; label="AArch64" ;;
    *) die "internal: unknown arch ${want_arch}" ;;
  esac
  if [[ "${em_hex}" != "${want_em}" ]]; then
    die "Binary arch mismatch: want ${label} (${want_arch}), ELF e_machine=${em_hex}. Re-download after a fixed release."
  fi
  ok "ELF ${label}"
}

main() {
  need_root
  if [[ "$(uname -s)" != "Linux" ]]; then
    die "Linux only"
  fi

  echo
  echo "  goose / GoOneShot installer"
  echo "  repo  ${REPO}"
  echo "  want  ${VERSION}"
  echo

  install_deps

  local arch tag url tmp dest link ver
  arch="$(detect_arch)"
  step "Detected architecture: linux-${arch}"

  read -r tag url <<<"$(resolve_asset "${arch}")"

  tmp="$(mktemp)"
  dest="${INSTALL_DIR}/${ASSET_PREFIX}-${tag}"
  link="${INSTALL_DIR}/${LINK_NAME}"

  step "Downloading ${ASSET_PREFIX} ${tag} (linux-${arch})"
  info "${url}"
  if ! download "${url}" "${tmp}"; then
    rm -f "${tmp}"
    die "Download failed: ${url}"
  fi

  step "Verifying binary"
  verify_elf "${tmp}" "${arch}"

  step "Installing binary"
  install -m 0755 "${tmp}" "${dest}"
  rm -f "${tmp}"
  ok "${dest}"

  step "Creating symlink ${LINK_NAME}"
  ln -sfn "${dest}" "${link}"
  ok "${link} -> ${dest}"

  step "Verify"
  ver="$("${link}" version 2>/dev/null || true)"
  if [[ -z "${ver}" ]]; then
    die "${link} version failed — binary may be wrong arch or corrupted"
  fi
  info "${ver}"

  echo
  echo "Done."
  echo "  Example: sudo ${LINK_NAME} -i wlan0 -A -l -w"
  echo
}

main "$@"
