#!/usr/bin/env bash
# Print this Mac's security posture as one JSON object, in the shape endpoints.json uses.
# Read-only: it changes no setting and needs no sudo.
# Usage: collectors/macos_posture.sh [EDR_PROCESS_NAME]
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: this collector runs on macOS only" >&2
  exit 1
fi

edr_process="${1:-}"

# on/off/unknown -> true/false/null, so a failed probe is never reported as a pass
state() {
  local output="$1" on="$2" off="$3"
  if [[ "$output" == *"$on"* ]]; then echo true
  elif [[ "$output" == *"$off"* ]]; then echo false
  else echo null
  fi
}

json_string() {
  local text="${1//\\/\\\\}"
  printf '"%s"' "${text//\"/\\\"}"
}

disk=$(state "$(fdesetup status 2>/dev/null || true)" "FileVault is On" "FileVault is Off")
firewall=$(state "$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null || true)" "enabled" "disabled")
sip=$(state "$(csrutil status 2>/dev/null || true)" "status: enabled" "status: disabled")
gatekeeper=$(state "$(spctl --status 2>/dev/null || true)" "assessments enabled" "assessments disabled")

edr_running=false
edr_seen=null
if [[ -n "$edr_process" ]] && pgrep -x "$edr_process" >/dev/null; then
  edr_running=true
  # A running process is the best local signal; the EDR console holds the real check-in time.
  edr_seen="\"$(date -u +%Y-%m-%dT%H:%M:%S.000Z)\""
fi

cat <<JSON
{
  "hostname": $(json_string "$(scutil --get LocalHostName 2>/dev/null || hostname -s)"),
  "owner": $(json_string "$(id -un)"),
  "platform": "macOS",
  "os_version": $(json_string "$(sw_vers -productVersion)"),
  "disk_encryption": $disk,
  "firewall": $firewall,
  "system_integrity": $sip,
  "gatekeeper": $gatekeeper,
  "edr_running": $edr_running,
  "edr_last_seen": $edr_seen
}
JSON
