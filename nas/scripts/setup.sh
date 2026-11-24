#!/usr/bin/env bash
# Wazuh SIEM setup for Synology DSM 7 (Container Manager).
# Run on the NAS from the deployment folder:  bash scripts/setup.sh
# Safe to re-run: keeps existing passwords (.env) and certificates.
set -euo pipefail

cd "$(dirname "$0")/.."
export PATH="$PATH:/usr/local/bin"

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

# --- 1. Prerequisites -------------------------------------------------------
command -v docker >/dev/null || die "docker not found. Install Container Manager in DSM Package Center."
docker info >/dev/null 2>&1 || die "Cannot talk to Docker. Is Container Manager running, and is your user in the 'docker' group (or run with sudo)?"
if docker compose version >/dev/null 2>&1; then DC="docker compose"
elif command -v docker-compose >/dev/null; then DC="docker-compose"
else die "docker compose not found."; fi

mmc=$(cat /proc/sys/vm/max_map_count)
if [ "$mmc" -lt 262144 ]; then
  if [ "$(id -u)" -eq 0 ]; then
    sysctl -w vm.max_map_count=262144 >/dev/null && log "Set vm.max_map_count=262144 (until reboot)"
  else
    warn "vm.max_map_count is $mmc (recommended 262144). Add the DSM boot task from INSTALL.md step 2."
  fi
fi

# --- 2. Secrets (.env) -------------------------------------------------------
# Secrets never go on a command line: argv is visible to every NAS user in `ps`
# (and to `docker inspect`). They travel through environment variables or stdin.
genpw() { # 24 random chars without look-alikes (0 O 1 l I) + guaranteed upper/lower/digit/symbol (Wazuh API policy)
  local r; r=$(LC_ALL=C tr -dc 'A-HJ-NP-Za-km-z2-9' </dev/urandom | head -c 24)
  printf '%sKx7.' "$r"
}

# set_secret KEY VALUE: write KEY=VALUE into .env; the value reaches awk via the environment.
set_secret() {
  local tmp; tmp=$(umask 077; mktemp ./.env.tmp.XXXXXX)
  SECRET_VALUE="$2" awk -v k="$1" \
    'index($0, k "=") == 1 { print k "=" ENVIRON["SECRET_VALUE"]; next } { print }' .env > "$tmp"
  chmod 600 "$tmp"; mv "$tmp" .env
}

# render TEMPLATE OUTPUT NAME...: replace __NAME__ with the value of the exported variable NAME.
# Plain string replacement (no regex), so characters like & / | \ in values are safe.
render() {
  local tpl=$1 out=$2; shift 2
  awk -v names="$*" 'BEGIN { n = split(names, a, " ") }
    { for (i = 1; i <= n; i++) { t = "__" a[i] "__"; v = ENVIRON[a[i]]; s = $0; o = ""
        while ((p = index(s, t)) > 0) { o = o substr(s, 1, p - 1) v; s = substr(s, p + length(t)) }
        $0 = o s }
      print }' "$tpl" > "$out"
}

if [ ! -f .env ]; then
  log "Creating .env with freshly generated passwords"
  (umask 077; cp .env.example .env)
fi
# Add settings introduced after .env was first created; generate missing passwords.
while IFS= read -r line; do
  case "$line" in ''|'#'*) continue ;; esac
  k=${line%%=*}
  grep -q "^${k}=" .env || { log "Adding new setting $k to .env"; echo "$line" >> .env; }
done < .env.example
for k in $(grep -E '^[A-Z_]*PASSWORD=$' .env | cut -d= -f1); do
  log "Generating $k"
  set_secret "$k" "$(genpw)"
done
chmod 600 .env
set -a; . ./.env; set +a
for v in BACKEND_SUBNET GRAFANA_ADMIN_PASSWORD GRAFANA_INDEXER_PASSWORD WAZUH_VERSION SIEM_IP LAN_SUBNET LAN_GATEWAY LAN_PARENT DASHBOARD_PORT INDEXER_ADMIN_PASSWORD DASHBOARD_PASSWORD WAZUH_API_PASSWORD ENROLLMENT_PASSWORD; do
  [ -n "${!v:-}" ] || die "$v is empty in .env"
done

FIRST_RUN=1
docker volume inspect wazuh_wazuh-indexer-data >/dev/null 2>&1 && FIRST_RUN=0

# --- 3. Render configs --------------------------------------------------------
hash_pw() { # the password reaches hash.sh through an environment variable (-env), not argv
  HASH_PW="$1" docker run --rm --entrypoint /bin/bash -e JAVA_HOME=/usr/share/wazuh-indexer/jdk -e HASH_PW \
    "wazuh/wazuh-indexer:${WAZUH_VERSION}" \
    /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -env HASH_PW 2>/dev/null \
    | grep -E '^\$2[aby]\$' | tail -1
}

# Rendered files hold secrets (API password, password hashes). Containers must read them
# (different uid), so they stay 644; the deployment folder itself is closed to other NAS users
# (700, not 750: on DSM every user is in the "users" group). Docker bind mounts are unaffected.
chmod 700 . config

if [ "$FIRST_RUN" -eq 1 ] || [ ! -f config/wazuh_indexer/internal_users.yml ]; then
  log "Pulling images (first time takes a while, ~2 GB)"
  $DC pull -q
  log "Hashing indexer passwords"
  ADMIN_HASH=$(hash_pw "$INDEXER_ADMIN_PASSWORD");        [ -n "$ADMIN_HASH" ]        || die "Could not hash admin password"
  KIBANASERVER_HASH=$(hash_pw "$DASHBOARD_PASSWORD");     [ -n "$KIBANASERVER_HASH" ] || die "Could not hash kibanaserver password"
  export ADMIN_HASH KIBANASERVER_HASH
  (umask 077; render templates/internal_users.yml.tmpl config/wazuh_indexer/internal_users.yml ADMIN_HASH KIBANASERVER_HASH)
  unset ADMIN_HASH KIBANASERVER_HASH
  chmod 644 config/wazuh_indexer/internal_users.yml   # indexer container user must read it
  [ "$FIRST_RUN" -eq 0 ] && warn "Indexer already initialised: password changes in .env are NOT applied to existing data (see INSTALL.md)."
fi

(umask 077; render templates/wazuh.yml.tmpl config/wazuh_dashboard/wazuh.yml WAZUH_API_PASSWORD)
chmod 644 config/wazuh_dashboard/wazuh.yml
sed -e "s|__DASHBOARD_PORT__|${DASHBOARD_PORT}|" templates/opensearch_dashboards.yml.tmpl \
  > config/wazuh_dashboard/opensearch_dashboards.yml

allowed_file=$(mktemp)
for cidr in $SYSLOG_ALLOWED_IPS; do printf '    <allowed-ips>%s</allowed-ips>\n' "$cidr"; done > "$allowed_file"
awk -v f="$allowed_file" '/__SYSLOG_ALLOWED_IPS__/ { while ((getline l < f) > 0) print l; next } { print }' \
  templates/wazuh_manager.conf.tmpl \
  | sed "s|__ARCHIVE_ALL_EVENTS__|${ARCHIVE_ALL_EVENTS:-no}|" > config/wazuh_cluster/wazuh_manager.conf
rm -f "$allowed_file"
chmod 644 config/wazuh_cluster/wazuh_manager.conf   # never world-writable: it is the manager's ossec.conf

# --- 4. Certificates ------------------------------------------------------------
if [ ! -f config/wazuh_indexer_ssl_certs/root-ca.pem ]; then
  log "Generating TLS certificates"
  mkdir -p config/wazuh_indexer_ssl_certs   # Synology's Docker refuses missing bind-mount sources
  $DC -f generate-indexer-certs.yml run --rm generator
fi

# --- 5. Start -------------------------------------------------------------------
docker volume create lookout_velociraptor-data >/dev/null   # external volume, must exist
case ",${COMPOSE_PROFILES:-}," in
  *,velociraptor,*) bash scripts/velociraptor-setup.sh ;;
esac
log "Starting Wazuh"
$DC up -d

log "Waiting for the manager to come up"
for i in $(seq 1 60); do
  docker exec wazuh-manager test -x /var/ossec/bin/wazuh-control 2>/dev/null \
    && docker exec wazuh-manager /var/ossec/bin/wazuh-control status 2>/dev/null | grep -q "wazuh-authd is running" && break
  sleep 5
done

# --- 6. Agent enrollment password ------------------------------------------------
current=$(docker exec wazuh-manager cat /var/ossec/etc/authd.pass 2>/dev/null || true)
if [ "$current" != "$ENROLLMENT_PASSWORD" ]; then
  log "Setting agent enrollment password"
  printf '%s' "$ENROLLMENT_PASSWORD" | docker exec -i wazuh-manager sh -c \
    'umask 027; cat > /var/ossec/etc/authd.pass; chown root:wazuh /var/ossec/etc/authd.pass'
  docker exec wazuh-manager /var/ossec/bin/wazuh-control restart >/dev/null
fi

# --- 7. Read-only indexer account for Grafana ---------------------------------------
log "Waiting for the indexer"
c=/usr/share/wazuh-indexer/config/certs
adm() { docker exec -i wazuh-indexer curl -sk --cert $c/admin.pem --key $c/admin-key.pem \
  -H 'Content-Type: application/json' -X "$1" "https://localhost:9200$2" --data-binary @-; }
for i in $(seq 1 60); do
  docker exec wazuh-indexer curl -sk --cert $c/admin.pem --key $c/admin-key.pem https://localhost:9200/_cluster/health 2>/dev/null \
    | grep -Eq '"status":"(green|yellow)"' && break
  sleep 5
done
log "Creating read-only indexer user for Grafana"
adm PUT /_plugins/_security/api/roles/grafana_ro >/dev/null <<'JSON'
{ "cluster_permissions": ["cluster_composite_ops_ro", "cluster_monitor"],
  "index_permissions": [ { "index_patterns": ["wazuh-alerts-*", "wazuh-archives-*", "wazuh-monitoring-*", "wazuh-statistics-*"],
                           "allowed_actions": ["read", "indices:admin/get", "indices:admin/mappings/get", "indices_monitor"] } ] }
JSON
printf '{"password":"%s","backend_roles":[],"description":"Grafana read-only"}' "$GRAFANA_INDEXER_PASSWORD" \
  | adm PUT /_plugins/_security/api/internalusers/grafana >/dev/null
echo '{"users":["grafana"]}' | adm PUT /_plugins/_security/api/rolesmapping/grafana_ro >/dev/null

log "Waiting for the dashboard (can take 2-4 minutes on first start)"
for i in $(seq 1 60); do
  # The NAS host cannot reach its own macvlan IP, so test from inside the shared namespace.
  code=$(docker exec wazuh-manager curl -sk -o /dev/null -w '%{http_code}' "https://127.0.0.1:${DASHBOARD_PORT}/" || true)
  case "$code" in 200|302|401) break ;; esac
  sleep 5
done

echo
log "Done. Wazuh:   https://${SIEM_IP}:${DASHBOARD_PORT}   (user: admin, INDEXER_ADMIN_PASSWORD)"
log "      Grafana: https://${SIEM_IP}:${GRAFANA_PORT}   (user: admin, GRAFANA_ADMIN_PASSWORD)"
case ",${COMPOSE_PROFILES:-}," in *,velociraptor,*)
log "      Velociraptor: https://${SIEM_IP}:${VELOCIRAPTOR_GUI_PORT}   (user: admin, VELOCIRAPTOR_ADMIN_PASSWORD)" ;; esac
log "Passwords are in $(pwd)/.env  — store them in your password manager."
log "Copy, don't retype: e.g.  grep '^INDEXER_ADMIN_PASSWORD=' .env | cut -d= -f2-"
