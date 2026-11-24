#!/usr/bin/env bash
# Create a private key + CSR for a server certificate. Run ON THE HOST that will use it;
# the private key never leaves that host. Only the CSR goes to the CA.
#
#   bash make-csr.sh -n NAME -s "DNS:host.home.arpa,IP:192.168.1.x" [-o DIR] [-c CA_CERT]
#
#   -n NAME   file name / common name (CN = first DNS name if given)
#   -s SANS   subjectAltName list, e.g. "DNS:siem.home.arpa,IP:192.168.1.50"
#   -o DIR    output directory          (default: ./NAME)
#   -c FILE   CA certificate: check the names against its name constraints before
#             you bother the CA (default: CA_CERT_LOCAL from ca/.env, if set)
#
# If the CA has name constraints (e.g. only *.home.arpa and your LAN ranges), a bare host
# name like "nas" is rejected: use nas.home.arpa / nas.local.
#
# Settings: ca/.env (copy ca/.env.example; not committed).
set -euo pipefail
envf="$(dirname "$0")/.env"; [ -f "$envf" ] && . "$envf"

usage() { sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
name=""; sans=""; dir=""; ca="${CA_CERT_LOCAL:-}"
while getopts "n:s:o:c:h" opt; do
  case $opt in
    n) name=$OPTARG ;; s) sans=$OPTARG ;; o) dir=$OPTARG ;; c) ca=$OPTARG ;;
    h) usage 0 ;; *) usage 1 ;;
  esac
done
[ -n "$name" ] && [ -n "$sans" ] || usage 1
dir=${dir:-./$name}
mkdir -p "$dir"; chmod 700 "$dir"
key="$dir/$name.key"; csr="$dir/$name.csr"
[ -e "$key" ] && { echo "$key already exists; refusing to overwrite."; exit 1; }

cn=$(printf '%s' "$sans" | tr ',' '\n' | sed -n 's/^ *DNS://p' | head -1)
cn=${cn:-$name}

if [ -n "$ca" ] && [ ! -f "$ca" ]; then
  echo "Note: CA certificate $ca not found; skipping the name-constraint check."; ca=""
fi
if [ -n "$ca" ]; then
  # Check every name against the CA's name constraints before the CA owner signs anything.
  allowed=$(openssl x509 -in "$ca" -noout -ext nameConstraints 2>/dev/null | sed -E -n 's/^ *(DNS|IP):/\1:/p')
  if [ -z "$allowed" ]; then
    echo "Note: CA has no (permitted) name constraints; skipping the check."
  else
    bad=""
    for s in $(printf '%s' "$sans" | tr ',' ' '); do
      t=${s%%:*}; v=${s#*:}
      ok=no
      while IFS= read -r a; do
        at=${a%%:*}; av=${a#*:}
        if [ "$t" = DNS ] && [ "$at" = DNS ]; then
          case "$av" in .*) [[ "$v" == *"$av" ]] && ok=yes ;; *) [ "$v" = "$av" ] || [[ "$v" == *".$av" ]] && ok=yes ;; esac
        elif [ "$t" = IP ] && [ "$at" = IP ]; then
          net=${av%%/*}; mask=${av#*/}
          ip2n() { local IFS=.; set -- $1; echo $(( ($1<<24)+($2<<16)+($3<<8)+$4 )); }
          [ $(( $(ip2n "$v") & $(ip2n "$mask") )) -eq $(( $(ip2n "$net") & $(ip2n "$mask") )) ] && ok=yes
        fi
      done <<< "$allowed"
      [ $ok = yes ] || bad+=" $s"
    done
    [ -z "$bad" ] || { echo "Not allowed by the CA's name constraints:$bad"; rmdir "$dir" 2>/dev/null || true; exit 1; }
    echo "Names OK for this CA."
  fi
fi

openssl req -new -newkey rsa:2048 -nodes -keyout "$key" -out "$csr" \
  -subj "/CN=$cn/O=${CA_ORG:-Home}" \
  -addext "subjectAltName=$sans" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" 2>/dev/null
chmod 600 "$key"
echo "Key: $key (keep on this host)"
echo "CSR: $csr -> copy to the CA host and run: sudo bash sign-cert.sh $(basename "$csr")"
