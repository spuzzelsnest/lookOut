#!/usr/bin/env bash
# Switch the Wazuh dashboard to a certificate signed by your own CA.
#
#   1. Key + CSR live in config/dashboard_tls/ (dashboard.key, dashboard.csr).
#   2. Sign dashboard.csr with your CA -> dashboard.crt
#   3. bash scripts/install-dashboard-cert.sh path/to/dashboard.crt [path/to/root-ca.crt]
#
# The root CA (optional) is only used to verify the chain before switching.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PATH:/usr/local/bin"

crt="${1:?usage: $0 signed.crt [root-ca.crt]}"
ca="${2:-}"
dir=config/dashboard_tls
key="$dir/dashboard.key"

[ -f "$key" ] || { echo "Missing $key"; exit 1; }
k=$(openssl pkey -in "$key" -pubout | openssl sha256)
c=$(openssl x509 -in "$crt" -noout -pubkey | openssl sha256)
[ "$k" = "$c" ] || { echo "Certificate does not match $key"; exit 1; }
if [ -n "$ca" ]; then openssl verify -CAfile "$ca" "$crt"; fi

[ "$(realpath "$crt")" = "$(realpath "$dir/dashboard.crt" 2>/dev/null || true)" ] || cp "$crt" "$dir/dashboard.crt"
chmod 644 "$dir/dashboard.crt"
openssl x509 -in "$dir/dashboard.crt" -noout -subject -enddate -ext subjectAltName

for kv in "DASHBOARD_CERT=./$dir/dashboard.crt" "DASHBOARD_KEY=./$key"; do
  name=${kv%%=*}
  if grep -q "^${name}=" .env; then sed -i "s|^${name}=.*|${kv}|" .env; else echo "$kv" >> .env; fi
done

if docker compose version >/dev/null 2>&1; then DC="docker compose"; else DC="docker-compose"; fi
$DC up -d wazuh.dashboard grafana   # both serve this certificate
echo "Wazuh dashboard and Grafana now use $dir/dashboard.crt"
