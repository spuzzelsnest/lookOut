# Wazuh SIEM on Synology DS920+

Single-node Wazuh 4.14.10 (manager + indexer + dashboard) in Container Manager,
tuned for a DS920+ with 12 GB RAM.

| What | Where |
|---|---|
| SIEM address | `<SIEM_IP>` (`SIEM_IP` in `.env`, own LAN IP via macvlan on `LAN_PARENT`) |
| Dashboard | `https://<SIEM_IP>:8443` — user `admin`, password = `INDEXER_ADMIN_PASSWORD` in `.env` |
| Grafana | `https://<SIEM_IP>:3000` — user `admin`, password = `GRAFANA_ADMIN_PASSWORD` in `.env` |
| Deployment folder | `/volume1/docker/lookout` |
| Secrets | `/volume1/docker/lookout/.env` (chmod 600, generated on first run) |
| Agent ports | 1514/tcp (events), 1515/tcp (enrollment, password protected) |
| Syslog | 514/udp, accepted from `SYSLOG_ALLOWED_IPS` (real source IPs, e.g. the UCG at `<GATEWAY_IP>`) |
| Wazuh API | 55000/tcp |
| Indexer API | internal Docker network only (no LAN, no internet) |

**Network layout.** The manager owns `<SIEM_IP>` on the LAN; the dashboard shares its
network namespace; the indexer is on an internal-only network. Because macvlan isolates the
parent host, **the NAS itself cannot reach `<SIEM_IP>`** — use any other machine. Keep
`<SIEM_IP>` out of the router's DHCP range. Docker allows only one macvlan network per parent
interface, so other containers needing a LAN IP must join `wazuh_lan`.

Memory caps: indexer 3.5 GB (2 GB heap), manager 2.5 GB, dashboard 1.5 GB, Grafana 512 MB.

## 1. Prerequisites

- DSM 7.2+ with **Container Manager** installed (Package Center).
- SSH enabled (Control Panel → Terminal & SNMP) and your user in the `docker` group,
  or run the scripts with `sudo`.

## 2. Kernel setting at boot (one time, in DSM)

The indexer wants `vm.max_map_count=262144`; DSM resets it on every reboot.

1. **Control Panel → Task Scheduler → Create → Triggered Task → User-defined script**
2. General: Task name `wazuh-max-map-count`, User **root**, Event **Boot-up**, Enabled
3. Task Settings → Run command:
   ```
   sysctl -w vm.max_map_count=262144
   ```
4. OK, then select the task and click **Run** once so it applies now.

## 3. Install

Copy this `nas/` folder to `/volume1/docker/lookout`, then on the NAS:

```bash
cd /volume1/docker/lookout && bash scripts/setup.sh
```

The script:
1. generates unique passwords into `.env` (no Wazuh demo passwords are ever used),
2. hashes them into the indexer's user file *before* first boot,
3. renders configs, generates TLS certificates,
4. starts the stack and sets the agent enrollment password.

First start takes 3–5 minutes. Re-running is safe.

## 4. Keep the disk in check

```bash
cd /volume1/docker/lookout && bash scripts/apply-retention.sh
```

Deletes Wazuh indices older than `RETENTION_DAYS` (default 90).

## 5. Firewall

Traffic to `.18` does not pass the DSM firewall (macvlan bypasses the host stack). Restrict
access on the UCG Max if needed; syslog senders are already limited by `SYSLOG_ALLOWED_IPS`.

## 6. Add agents

Dashboard → **Agents management → Deploy new agent**. Use the NAS IP as server address.
Server address: `<SIEM_IP>`. Agents need the enrollment password (`ENROLLMENT_PASSWORD` in `.env`), e.g. Linux:

```bash
sudo WAZUH_MANAGER=<SIEM_IP> WAZUH_REGISTRATION_PASSWORD='<enrollment-password>' apt-get install wazuh-agent
```

## 7. UniFi (UCG Max) logs

UniFi Network → **Settings → CyberSecure → Traffic Logging → Activity Logging (Syslog)**:
**SIEM Server**, `<SIEM_IP>`, port `514`. Tick Security Detections, Firewall Default
Policy, Admin Activity (+ Clients/Devices if wanted). The UCG sends from its address on the
SIEM's LAN (`<GATEWAY_IP>`); put that in `SYSLOG_ALLOWED_IPS`, add others there and re-run setup.

How the decoder and every rule work, and how to change them safely: [UNIFI-RULES.md](UNIFI-RULES.md).

Decoders: `config/wazuh_cluster/decoders/unifi_decoders.xml` · Rules (IDs 100200–100299):
`config/wazuh_cluster/rules/unifi_rules.xml`

| Rule | Level | Fires on |
|---|---|---|
| 100211 | 8 | IPS blocked a threat |
| 100212 | 12 | IPS detected but **did not block** |
| 100213 | 11 | IPS blocked a high/critical-risk threat |
| 100214 | 10 | 10+ IPS hits from one source in 5 min |
| 100215 | 12 | A **LAN host** triggered IPS (infected device?) |
| 100220/1 | 12 | Honeypot touched |
| 100230 / 100231 | 4 / 10 | Firewall block / 30+ ports from one source in 60 s (scan) |
| 100240 / 100244 | 5 / 7 | Admin access / console accessed remotely |
| 100242 / 100243 | 9 / 11 | Failed admin login / 5+ in 5 min |
| 100250 | 7 | UniFi device offline / disconnected |

Test a log line without touching live data:

```bash
docker exec -it wazuh-manager /var/ossec/bin/wazuh-logtest
```

Edits to the decoder/rule files are picked up by logtest immediately; reload the live
engine with `docker exec wazuh-manager /var/ossec/bin/wazuh-control restart`.

`ARCHIVE_ALL_EVENTS=yes` in `.env` writes every raw event to
`/var/ossec/logs/archives/archives.log` (useful when writing decoders). Set it back to
`no` and re-run `scripts/setup.sh` for normal operation.

## 8. Grafana

Grafana shares `<SIEM_IP>` (port 3000) and the dashboard's TLS certificate. It reads the
indexer as user `grafana` (role `grafana_ro`: read-only on `wazuh-*` indices, created by
`setup.sh`). Provisioned in folder **Wazuh**:

- **SIEM overview**: alert counts, severity over time, top rules/agents, latest level 7+
- **UniFi security**: IPS blocked / not blocked, internal hosts flagged, top attackers,
  signatures, targeted ports, firewall blocks, admin logins

Dashboards are files in `config/grafana/dashboards/` (read-only in the UI). To customise
one, use *Save as* in Grafana to make an editable copy.

## Day-to-day

```bash
cd /volume1/docker/lookout
docker compose ps                 # status
docker compose logs -f --tail 50  # logs
docker compose restart            # restart
docker compose down               # stop (data is kept in Docker volumes)
```

**Upgrade:** set `WAZUH_VERSION` in `.env` to the new release, check the
[upgrade notes](https://github.com/wazuh/wazuh-docker/releases), then
`docker compose pull && docker compose up -d`.

**Changing passwords after the first start:** editing `.env` alone is not enough,
because the indexer keeps users in its security index. Follow Wazuh's
"Changing the default password of Wazuh users" procedure for Docker
(hash.sh + securityadmin.sh), then update `.env`.

## 9. Velociraptor (endpoint forensics)

Velociraptor server, sharing `<SIEM_IP>`: GUI on `VELOCIRAPTOR_GUI_PORT` (8889), clients
connect to `VELOCIRAPTOR_FRONTEND_PORT` (8000). Off by default. To enable, set in `.env`:

```
COMPOSE_PROFILES=velociraptor
```

and re-run `bash scripts/setup.sh`. `scripts/velociraptor-setup.sh` then downloads the pinned
static binary (`VELOCIRAPTOR_VERSION`, checked against `VELOCIRAPTOR_SHA256`), generates
`config/velociraptor/server.config.yaml` once (it contains the server's private CA: back it
up, never commit it), creates GUI user `admin` with `VELOCIRAPTOR_ADMIN_PASSWORD`, and writes
`client.config.yaml` for building client installers. Data: Docker volume
`lookout_velociraptor-data`. The GUI uses Velociraptor's own self-signed certificate.

## Trusted dashboard certificate (own CA)

Wazuh (8443) and Grafana (3000) serve `config/dashboard_tls/dashboard.crt`, signed by your
home CA for `<SIEM_FQDN>` / `<SIEM_IP>` (expiry: see `SITE.md`). Renewing uses the tools in
[`../ca/`](../ca/README.md):

```bash
# on the NAS (key stays here)
bash ca/make-csr.sh -n dashboard -s "DNS:<SIEM_FQDN>,IP:<SIEM_IP>" -o config/dashboard_tls -c config/dashboard_tls/root-ca.crt
# on <CA_HOST>:   sudo bash sign-cert.sh dashboard.csr
# back on the NAS
bash scripts/install-dashboard-cert.sh /path/to/dashboard.crt config/dashboard_tls/root-ca.crt
```

Internal certificates between indexer, manager and dashboard stay on the Wazuh-generated CA.
