#!/bin/sh
# AgentWatch MDM script for macOS and Linux (Jamf, Intune for macOS, Kandji, or cron).
#
# Run it as root on a schedule (daily down to every 4 hours). Each run:
#   1. puts the pinned agentwatch binary at /usr/local/agentwatch/bin/agentwatch
#      (downloaded from the GitHub release and checked against the SHA-256
#      pinned below, or taken from --binary), only when its hash changed;
#   2. writes the managed (machine-wide, locked) hooks for each agent, again,
#      so a removed or edited hook file is repaired;
#   3. enrols the machine with an enrolment token, once.
# A failure for one agent never stops the others.
#
# Usage:
#   agentwatch-mdm.sh [--agents claude-code,cursor,codex,copilot|all] [--modules hooks]
#                     [--mode dry_run|enforce] [--api-url URL] [--token-file PATH]
#                     [--binary PATH] [--cacert PATH] [--dry-run] [--uninstall]
#
# The enrolment token is read from --token-file (pushed by the MDM as a
# root-only file). It is never printed or passed on a command line.
#
# Exit codes: 0 done; 1 some agents failed; 2 usage error; 3 binary download
# or checksum failed; 4 enrolment failed; 5 not root (managed hooks need root).
set -u

SCRIPT_VERSION="1"
# BEGIN PINNED (scripts/pin-checksums.sh rewrites this block at release)
AW_VERSION="0.2.0"
AW_SUMS="
02f2befb5bce20d38aff18ee124e9ea8d9d662cd700b5b75fceb2c03ae094fc0  agentwatch-0.2.0-darwin-arm64
c9c43796f94da69397453096a36ddfe0dafd6cca19143ddbead5700235b91c09  agentwatch-0.2.0-darwin-x64
2fb9ee11016a816a968d9a1d542d692d89f638b7a64490a404cbba54f7ac00f3  agentwatch-0.2.0-linux-arm64
53c322e60886652831f119d2bbb535e440e5dcdac08a1890a0625b1b4eee6fee  agentwatch-0.2.0-linux-x64
"
# END PINNED
# Tests only (never with root): AW_MDM_ALLOW_USER=1 AW_MDM_TEST_SUMS="<sha>  <asset>".
if [ "${AW_MDM_ALLOW_USER:-0}" = "1" ] && [ "$(id -u)" != "0" ] && [ -n "${AW_MDM_TEST_SUMS:-}" ]; then
  AW_SUMS="$AW_MDM_TEST_SUMS"
fi
RELEASES="https://github.com/chinmayNayar/agentwatch-plugins/releases/download"
DEST="${AW_MDM_DEST:-/usr/local/agentwatch/bin/agentwatch}"

agents="all"; modules="hooks"; mode=""; api_url=""; token_file=""; binary=""; dry=0; uninstall=0
log() { printf 'agentwatch-mdm[%s]: %s\n' "$SCRIPT_VERSION" "$*"; }
usage() { sed -n '2,26p' "$0" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --agents) agents="${2:-}"; shift 2 ;;
    --modules) modules="${2:-}"; shift 2 ;;
    --mode) mode="${2:-}"; shift 2 ;;
    --api-url) api_url="${2:-}"; shift 2 ;;
    --token-file) token_file="${2:-}"; shift 2 ;;
    --binary) binary="${2:-}"; shift 2 ;;
    --cacert) export SSL_CERT_FILE="${2:-}"; shift 2 ;;
    --dry-run) dry=1; shift ;;
    --uninstall) uninstall=1; shift ;;
    -h|--help) usage ;;
    *) log "unknown option $1"; usage ;;
  esac
done

case "$mode" in ""|dry_run|enforce) ;; *) log "--mode must be dry_run or enforce"; exit 2 ;; esac
[ "$agents" = "all" ] && agents="claude-code,cursor,codex,copilot"
case ",$modules," in *,discovery,*) log "discovery is not available in this version; skipping it" ;; esac

if [ "$(id -u)" != "0" ] && [ "${AW_MDM_ALLOW_USER:-0}" != "1" ]; then
  log "run as root: managed hooks are machine-wide"; exit 5
fi

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

asset_name() {
  os=$(uname -s | tr '[:upper:]' '[:lower:]'); arch=$(uname -m)
  case "$arch" in x86_64|amd64) arch=x64 ;; arm64|aarch64) arch=arm64 ;; *) return 1 ;; esac
  case "$os" in darwin|linux) ;; *) return 1 ;; esac
  echo "agentwatch-$AW_VERSION-$os-$arch"
}

place_binary() {
  asset=$(asset_name) || { log "unsupported platform $(uname -sm)"; return 3; }
  want=$(printf '%s\n' "$AW_SUMS" | awk -v a="$asset" '$2 == a {print $1}')
  [ -n "$want" ] || { log "no pinned checksum for $asset"; return 3; }
  if [ -x "$DEST" ] && [ "$(sha256 "$DEST")" = "$want" ]; then
    log "binary up to date ($AW_VERSION)"; return 0
  fi
  tmp=$(mktemp "${TMPDIR:-/tmp}/aw.XXXXXX") || return 3
  if [ -n "$binary" ]; then
    cp "$binary" "$tmp" || return 3
  else
    curl -fsSL --retry 3 --max-time 120 -o "$tmp" "$RELEASES/v$AW_VERSION/$asset" || { rm -f "$tmp"; log "download failed"; return 3; }
  fi
  got=$(sha256 "$tmp")
  if [ "$got" != "$want" ]; then
    rm -f "$tmp"; log "checksum mismatch for $asset: refusing it"; return 3
  fi
  if [ "$dry" = "1" ]; then rm -f "$tmp"; log "dry run: would install $asset at $DEST"; return 0; fi
  mkdir -p "$(dirname "$DEST")" && chmod 0755 "$tmp" && mv -f "$tmp" "$DEST" || return 3
  [ "$(id -u)" = "0" ] && chown 0:0 "$DEST" 2>/dev/null
  log "installed $asset at $DEST"
}

rc=0
if [ "$uninstall" = "1" ]; then
  IFS=','; for a in $agents; do
    if [ "$dry" = "1" ]; then log "dry run: would remove managed hooks for $a"; continue; fi
    "$DEST" uninstall "$a" --managed || { log "removing $a failed"; rc=1; }
  done; unset IFS
  exit $rc
fi

place_binary || exit $?

case ",$modules," in
  *,hooks,*)
    IFS=','; for a in $agents; do
      if [ "$dry" = "1" ]; then
        if "$DEST" install "$a" --managed --dry-run >/dev/null 2>&1; then log "dry run: $a ok"; else log "dry run: $a would fail"; rc=1; fi
        continue
      fi
      if "$DEST" install "$a" --managed --yes >/dev/null; then log "$a: managed hooks in place"; else log "$a: install failed"; rc=1; fi
    done; unset IFS ;;
esac

if [ -n "$mode" ] && [ "$dry" = "0" ]; then
  "$DEST" mode "$mode" --yes >/dev/null && log "mode $mode" || rc=1
fi

if [ -n "$token_file" ] && [ "$dry" = "0" ]; then
  if "$DEST" status 2>/dev/null | grep -q 'Signed in:  yes'; then
    log "already enrolled"
  else
    set -- enroll --token-file "$token_file"
    [ -n "$api_url" ] && set -- "$@" --api-url "$api_url"
    "$DEST" "$@" >/dev/null || { log "enrolment failed"; exit 4; }
    log "enrolled"
  fi
fi
exit $rc
