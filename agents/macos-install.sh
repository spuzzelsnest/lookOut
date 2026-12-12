#!/usr/bin/env bash
# Install and enroll the Wazuh agent on this Mac (Apple silicon).
#
#   bash agents/macos-install.sh --check   test prerequisites only, changes nothing
#   bash agents/macos-install.sh           install (asks for your Mac password)
#
# Run as your normal user, not with sudo: it uses your SSH key to read the enrollment
# password from the NAS. Settings: agents/.env (copy agents/.env.example).
#
# Remove again:
#   sudo /Library/Ossec/bin/wazuh-control stop
#   sudo launchctl bootout system /Library/LaunchDaemons/com.wazuh.agent.plist
#   sudo rm -rf /Library/Ossec /Library/LaunchDaemons/com.wazuh.agent.plist /Library/StartupItems/WAZUH
set -euo pipefail

# Keep at or below the manager version. SHA-512 as published on packages.wazuh.com.
VERSION=4.14.10
SHA512=2bc50f1e5ff61760d90cc020c716745188d315da818b7e62d227b12232447d219d2cb0db83d3295e156ab7b3c92b83fc5ccfd1785eba63b991215bef9bbbb066

log() { printf '==> %s\n' "$*"; }
die() { printf '[x] %s\n' "$*" >&2; exit 1; }

envf="$(dirname "$0")/.env"
[ -f "$envf" ] || die "Missing $envf (copy .env.example)"
. "$envf"
: "${SIEM_IP:?}" "${NAS_SSH:?}" "${NAS_DIR:?}"

[ "$(id -u)" -ne 0 ]        || die "Run as your normal user, without sudo."
[ "$(uname -s)" = Darwin ]  || die "This script is for macOS."
[ "$(uname -m)" = arm64 ]   || die "This script is for Apple silicon Macs."
[ ! -e /Library/Ossec ]     || die "/Library/Ossec already exists: an agent is already installed."

for p in 1514 1515; do
  nc -z -G 5 "$SIEM_IP" "$p" 2>/dev/null || die "Cannot reach $SIEM_IP port $p."
done
log "SIEM reachable on 1514 and 1515"

pass=$(ssh -o BatchMode=yes -o ConnectTimeout=8 "$NAS_SSH" \
  "grep '^ENROLLMENT_PASSWORD=' '$NAS_DIR/.env' | cut -d= -f2-" 2>/dev/null) || true
[ -n "$pass" ] || die "Could not read ENROLLMENT_PASSWORD over SSH from the NAS."
log "Enrollment password read from the NAS"

name=$(scutil --get LocalHostName)
log "Agent name: $name"
if [ "${1:-}" = --check ]; then log "All checks passed. Nothing was installed."; exit 0; fi

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
pkg="$tmp/wazuh-agent.pkg"
log "Downloading Wazuh agent $VERSION"
curl -fsSL -o "$pkg" "https://packages.wazuh.com/4.x/macos/wazuh-agent-${VERSION}-1.arm64.pkg"
echo "$SHA512  $pkg" | shasum -a 512 -c - >/dev/null || die "Checksum mismatch, not installing."
sig=$(pkgutil --check-signature "$pkg") || die "Package is not signed, not installing."
grep -q "Developer ID Installer: Wazuh" <<<"$sig" || die "Package is not signed by Wazuh, not installing."
log "Checksum and Wazuh signature OK"

log "Installing (macOS asks for your password)"
sudo -v
# The installer reads its settings from this fixed path. No password goes in here.
sudo rm -f /tmp/wazuh_envs
printf "WAZUH_MANAGER='%s' WAZUH_AGENT_NAME='%s'\n" "$SIEM_IP" "$name" | sudo tee /tmp/wazuh_envs >/dev/null
sudo installer -pkg "$pkg" -target /
sudo rm -f /tmp/wazuh_envs

printf '%s' "$pass" | sudo sh -c 'umask 077; cat > /Library/Ossec/etc/authd.pass'
sudo chown root:wazuh /Library/Ossec/etc/authd.pass
sudo chmod 640 /Library/Ossec/etc/authd.pass

log "Starting the agent"
sudo /Library/Ossec/bin/wazuh-control restart

for _ in $(seq 1 30); do
  if sudo grep -q "^status='connected'" /Library/Ossec/var/run/wazuh-agentd.state 2>/dev/null; then
    log "Connected: $name is reporting to $SIEM_IP"
    exit 0
  fi
  sleep 2
done
sudo tail -15 /Library/Ossec/logs/ossec.log
die "Installed, but not connected after 60 seconds. See the log lines above."
