#!/usr/bin/env bash
# Sign a CSR with the home root CA. Run ON THE CA HOST as root.
#
#   sudo bash sign-cert.sh [options] request.csr
#
#   -o FILE   output certificate        (default: request.csr with .crt)
#   -d DAYS   validity in days          (default: 825, the maximum Apple accepts)
#   -c FILE   CA certificate            (default: CA_CERT from .env next to this script)
#   -k FILE   CA private key            (default: found automatically by matching -c;
#                                        pass it if the key is passphrase-protected)
#
# Server certificates only (CA:FALSE). Keeps SAN / keyUsage / extendedKeyUsage from the CSR.
# The output file is owned by the user who ran sudo.
# Settings: .env next to this script (copy ca/.env.example; not committed).
set -euo pipefail
envf="$(dirname "$0")/.env"; [ -f "$envf" ] && . "$envf"

usage() { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

ca_crt=${CA_CERT:-/usr/local/share/ca-certificates/home-root-ca.crt}
key=""; out=""; days=825
while getopts "o:d:c:k:h" opt; do
  case $opt in
    o) out=$OPTARG ;;
    d) days=$OPTARG ;;
    c) ca_crt=$OPTARG ;;
    k) key=$OPTARG ;;
    h) usage 0 ;;
    *) usage 1 ;;
  esac
done
shift $((OPTIND - 1))
csr=${1:-}
[ -n "$csr" ] || usage 1
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo."; exit 1; }
[ -f "$csr" ]    || { echo "CSR not found: $csr"; exit 1; }
[ -f "$ca_crt" ] || { echo "CA certificate not found: $ca_crt"; exit 1; }
[[ "$days" =~ ^[0-9]+$ ]] && [ "$days" -le 825 ] || { echo "-d must be a number <= 825"; exit 1; }
out=${out:-${csr%.csr}.crt}

openssl req -in "$csr" -noout -verify >/dev/null
echo "Request : $(openssl req -in "$csr" -noout -subject)"
echo "Names   : $(openssl req -in "$csr" -noout -text | grep -A1 'Subject Alternative Name' | tail -1 | sed 's/^ *//')"

if [ -z "$key" ]; then
  want=$(openssl x509 -in "$ca_crt" -noout -pubkey | openssl sha256)
  while IFS= read -r -d '' f; do
    got=$(openssl pkey -in "$f" -pubout -passin pass: 2>/dev/null | openssl sha256) || continue
    if [ "$got" = "$want" ]; then key=$f; break; fi
  done < <(find /root /etc /opt /srv /home /var/lib -xdev -type f -size -20k \
             \( -name '*.key' -o -name '*.pem' \) -not -path '/var/lib/docker/*' -print0 2>/dev/null)
  [ -n "$key" ] || { echo "CA key not found automatically (passphrase-protected?). Pass it with -k."; exit 1; }
fi
echo "CA key  : $key"

serial="$(dirname "$key")/$(basename "${ca_crt%.*}").srl"
openssl x509 -req -in "$csr" -CA "$ca_crt" -CAkey "$key" \
  -CAserial "$serial" -CAcreateserial -days "$days" -sha256 \
  -copy_extensions copy \
  -extfile <(printf '%s\n' 'basicConstraints=critical,CA:FALSE' \
                           'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid,issuer') \
  -out "$out"
if [ -n "${SUDO_USER:-}" ]; then chown "$SUDO_USER": "$out"; fi
chmod 644 "$out"

# Fails here if a name in the CSR is outside the CA's name constraints.
openssl verify -CAfile "$ca_crt" "$out"
openssl x509 -in "$out" -noout -subject -enddate
echo "Done: $out"
