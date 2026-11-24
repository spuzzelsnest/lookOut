#!/usr/bin/env bash
# Creates an index lifecycle (ISM) policy that deletes Wazuh alert/monitoring
# indices older than RETENTION_DAYS (from .env, default 90), so the NAS disk
# does not slowly fill up. Safe to re-run.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PATH:/usr/local/bin"
set -a; . ./.env; set +a
DAYS="${RETENTION_DAYS:-90}"

policy=$(cat <<EOF
{
  "policy": {
    "description": "Delete Wazuh indices after ${DAYS} days",
    "default_state": "hot",
    "states": [
      { "name": "hot",
        "actions": [],
        "transitions": [ { "state_name": "delete", "conditions": { "min_index_age": "${DAYS}d" } } ] },
      { "name": "delete",
        "actions": [ { "delete": {} } ],
        "transitions": [] }
    ],
    "ism_template": [
      { "index_patterns": ["wazuh-alerts-*", "wazuh-archives-*", "wazuh-monitoring-*", "wazuh-statistics-*"], "priority": 100 }
    ]
  }
}
EOF
)

# Run curl inside the manager container (it can reach the indexer); credentials go via stdin, not argv.
api() { # method path [body]
  local body="${3:-}"
  { printf 'user = "admin:%s"\n' "$INDEXER_ADMIN_PASSWORD"; } | \
  docker exec -i wazuh-manager curl -sk -K - -X "$1" "https://wazuh.indexer:9200$2" \
    -H 'Content-Type: application/json' ${body:+--data-raw "$body"}
}

existing=$(api GET /_plugins/_ism/policies/wazuh-retention || true)
if echo "$existing" | grep -q '"_seq_no"'; then
  seq=$(echo "$existing" | sed -n 's/.*"_seq_no":\([0-9]*\).*/\1/p')
  term=$(echo "$existing" | sed -n 's/.*"_primary_term":\([0-9]*\).*/\1/p')
  api PUT "/_plugins/_ism/policies/wazuh-retention?if_seq_no=${seq}&if_primary_term=${term}" "$policy"; echo
else
  api PUT /_plugins/_ism/policies/wazuh-retention "$policy"; echo
fi

# Attach the policy to indices that already exist (new ones pick it up via ism_template).
for pat in wazuh-alerts-* wazuh-archives-* wazuh-monitoring-* wazuh-statistics-*; do
  api POST "/_plugins/_ism/add/${pat}" '{"policy_id":"wazuh-retention"}'; echo
done
# Single node: ISM's own system indices must not expect a replica, or health stays yellow.
# They are protected system indices, so use the admin client certificate.
c=/usr/share/wazuh-indexer/config/certs
adm() { docker exec wazuh-indexer curl -sk --cert $c/admin.pem --key $c/admin-key.pem \
  -H 'Content-Type: application/json' -X "$1" "https://localhost:9200$2" --data-raw "$3"; echo; }
adm PUT /_cluster/settings '{"persistent":{"plugins.index_state_management.history.number_of_replicas":0}}'
adm PUT '/.opendistro-ism-config,.opendistro-ism-managed-index-history-*,.opendistro-job-scheduler-lock/_settings?ignore_unavailable=true' \
  '{"index":{"number_of_replicas":0}}'

echo "Retention policy: delete after ${DAYS} days."
