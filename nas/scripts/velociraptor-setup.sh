#!/usr/bin/env bash
# Prepare the Velociraptor server for lookOut. Called by setup.sh when
# COMPOSE_PROFILES contains "velociraptor"; safe to re-run.
#
#  1. downloads the pinned static Linux binary and checks its SHA-256
#  2. generates config/velociraptor/server.config.yaml (once; it holds the server's CA key)
#  3. creates the "admin" GUI user from VELOCIRAPTOR_ADMIN_PASSWORD
#  4. writes config/velociraptor/client.config.yaml for building client installers
#
# The binary only ever runs inside a throwaway alpine container, never on DSM itself.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PATH:/usr/local/bin"
set -a; . ./.env; set +a

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

v=${VELOCIRAPTOR_VERSION:?}; sha=${VELOCIRAPTOR_SHA256:?}
dir=config/velociraptor; bin=$dir/bin/velociraptor
mkdir -p "$dir/bin"; chmod 700 "$dir"

# --- 1. binary ---------------------------------------------------------------------
if [ ! -x "$bin" ] || [ "$(cat "$dir/bin/VERSION" 2>/dev/null)" != "$v" ]; then
  url="https://github.com/Velocidex/velociraptor/releases/download/v${v}/velociraptor-v${v}-linux-amd64-musl.gz"
  log "Downloading Velociraptor $v"
  curl -fsSL -o "$bin.gz.tmp" "$url"
  echo "${sha}  $bin.gz.tmp" | sha256sum -c - >/dev/null || { rm -f "$bin.gz.tmp"; die "SHA-256 mismatch for $url"; }
  gunzip -c "$bin.gz.tmp" > "$bin.tmp" && rm -f "$bin.gz.tmp"
  chmod 755 "$bin.tmp" && mv "$bin.tmp" "$bin" && echo "$v" > "$dir/bin/VERSION"
fi

docker volume create lookout_velociraptor-data >/dev/null
vr() { # run the binary in a throwaway container with the config dir and data volume
  docker run --rm -i -v "$(pwd)/$dir:/vr" -v lookout_velociraptor-data:/data \
    "alpine:${ALPINE_VERSION}" /vr/bin/velociraptor "$@"
}

# --- 2. server config ----------------------------------------------------------------
if [ ! -s "$dir/server.config.yaml" ]; then
  log "Generating Velociraptor server config"
  merge=$(cat <<JSON
{"Client":   {"server_urls": ["https://${SIEM_IP}:${VELOCIRAPTOR_FRONTEND_PORT}/"]},
 "Frontend": {"hostname": "${SIEM_IP}", "bind_address": "0.0.0.0", "bind_port": ${VELOCIRAPTOR_FRONTEND_PORT}},
 "GUI":      {"bind_address": "0.0.0.0", "bind_port": ${VELOCIRAPTOR_GUI_PORT},
              "public_url": "https://${SIEM_IP}:${VELOCIRAPTOR_GUI_PORT}/app/index.html"},
 "API":      {"bind_address": "127.0.0.1"},
 "Datastore":{"location": "/data", "filestore_directory": "/data"},
 "Logging":  {"output_directory": "/data/logs", "separate_logs_per_component": true}}
JSON
)
  umask 077
  vr config generate --merge "$merge" > "$dir/server.config.yaml.tmp"
  grep -q "^Frontend:" "$dir/server.config.yaml.tmp" || die "config generate failed"
  mv "$dir/server.config.yaml.tmp" "$dir/server.config.yaml"
  umask 022
fi
chmod 600 "$dir/server.config.yaml"

# Own-CA certificate (only when install-dashboard-cert.sh set DASHBOARD_CERT + DASHBOARD_ROOT_CA).
# Velociraptor only supports a custom cert in the Frontend section, and it then serves BOTH the
# GUI (8889) and the client frontend (8000). So clients must trust your CA instead of expecting a
# self-signed server cert: Client.use_self_signed_ssl=false + Client.Crypto.root_certs.
# Frontend.certificate (internal CA) stays untouched, as the Velociraptor docs require.
# Applied once; clients built from client.config.yaml afterwards trust your CA.
if [ -n "${DASHBOARD_CERT:-}" ] && ! grep -q "^  tls_certificate_filename:" "$dir/server.config.yaml"; then
  root_ca=${DASHBOARD_ROOT_CA:-./config/dashboard_tls/root-ca.crt}
  [ -s "$root_ca" ] || die "DASHBOARD_ROOT_CA ($root_ca) not found: needed so Velociraptor clients trust the GUI/frontend cert"
  openssl verify -CAfile "$root_ca" "$DASHBOARD_CERT" >/dev/null || die "$DASHBOARD_CERT is not signed by $root_ca"
  log "Velociraptor GUI + frontend: using $DASHBOARD_CERT (clients trust $root_ca)"
  tmp=$(umask 077; mktemp "$dir/server.config.yaml.XXXXXX")
  awk -v ca="$root_ca" 'BEGIN { sec = ""; fdone = 0 }
    /^[A-Za-z]/ { sec = $0 }
    { print }
    sec == "Client:" && $0 == "Client:" {
      print "  use_self_signed_ssl: false"
      print "  Crypto:"
      print "    root_certs: |"
      while ((getline l < ca) > 0) if (l != "") print "      " l
      close(ca) }
    sec == "Frontend:" && !fdone && /^  bind_port:/ {
      print "  tls_certificate_filename: /tls/cert.pem"
      print "  tls_private_key_filename: /tls/key.pem"
      fdone = 1 }' "$dir/server.config.yaml" > "$tmp"
  grep -q "^  tls_certificate_filename: /tls/cert.pem" "$tmp" && grep -q "^  use_self_signed_ssl: false" "$tmp" \
    || { rm -f "$tmp"; die "could not add the certificate settings to server.config.yaml"; }
  chmod 600 "$tmp"; mv "$tmp" "$dir/server.config.yaml"
fi

# --- 3. admin user (idempotent: re-sets the password) ----------------------------------
log "Setting Velociraptor admin user"
# Known limitation: Velociraptor's "user add" only takes the password as an argument (or from a
# terminal prompt), so it is briefly visible in `ps` on the NAS while this one command runs.
vr --config /vr/server.config.yaml user add admin "${VELOCIRAPTOR_ADMIN_PASSWORD:?}" --role administrator >/dev/null

# --- 4. client config -------------------------------------------------------------------
vr --config /vr/server.config.yaml config client > "$dir/client.config.yaml"
chmod 600 "$dir/client.config.yaml"
log "Velociraptor ready: GUI https://${SIEM_IP}:${VELOCIRAPTOR_GUI_PORT}  (admin / VELOCIRAPTOR_ADMIN_PASSWORD)"
