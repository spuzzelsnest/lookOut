# lookOut

Home network security monitoring: SIEM, dashboards and endpoint forensics, running on a
Synology DS920+ (own LAN address `SIEM_IP`, see `nas/.env`).

```
                         Internet
                            │
                     UCG Max (IPS) ──── CEF syslog 514/udp ─────┐
                            │                                   ▼
   PCs / Mac / servers ─────┼──── Wazuh agents 1514/1515 ──► Wazuh manager ──► Wazuh indexer
                            │                                   │                 │
   Raspberry Pi sensor ─────┘ (todo: Suricata on mirror port)   ▼                 ▼
                                                         Wazuh dashboard      Grafana
                                                         :8443                :3000
```

| Component | Status | Where |
|---|---|---|
| Wazuh 4.14.10 (manager, indexer, dashboard) | running | [nas/](nas/INSTALL.md) |
| UniFi UCG Max → Wazuh (decoders + rules 100200–100299) | running | [nas/config/wazuh_cluster](nas/INSTALL.md#7-unifi-ucg-max-logs) |
| Grafana 13 (SIEM overview, UniFi security) | running | [nas/config/grafana](nas/INSTALL.md#8-grafana) |
| Velociraptor 0.77 server (endpoint forensics / hunting) | ready, off by default | [nas/](nas/INSTALL.md#9-velociraptor-endpoint-forensics) |
| Suricata sensor on a Raspberry Pi | planned | |
| Home CA tools (certificates) | ready | [ca/](ca/README.md) |

Deployment folder on the NAS: `/volume1/docker/lookout` (`bash scripts/setup.sh`).
Secrets live only in `.env` on the NAS and are never committed.

## Configuration

Everything site-specific lives in `.env` files that are **not committed**:

| File | Holds | Template |
|---|---|---|
| `nas/.env` (on the NAS) | SIEM IP, LAN subnet/gateway, syslog senders, versions, generated passwords | [`nas/.env.example`](nas/.env.example) |
| `ca/.env` | CA certificate path, organisation name | [`ca/.env.example`](ca/.env.example) |
| `SITE.md` | your own notes: real IPs, host names, certificate expiry | — |

Docs use placeholders: `<SIEM_IP>` (= `SIEM_IP`), `<GATEWAY_IP>` (= `LAN_GATEWAY`),
`<SIEM_FQDN>` (the name in the dashboard certificate), `<CA_HOST>` (the machine with the CA key).
