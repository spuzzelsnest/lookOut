# UniFi → Wazuh: how it works and how to maintain it

This explains every part of the UniFi integration, so you can change it by hand.
Values for your own network (IPs, host names) are in your local `SITE.md`, not here.

## 1. The path of one event

```
UniFi gateway ──CEF syslog, UDP 514──► Wazuh manager ──► decoder ──► rules ──► alert
  (Traffic Logging →                     (accepts only      reads        picks       stored in the
   Activity Logging → SIEM Server)        SYSLOG_ALLOWED_IPS) fields      a level     indexer → Grafana
```

1. **UniFi** sends one line per event. Example (shortened):
   `CEF:0|Ubiquiti|UniFi Network|11.1.61|200|Threat Detected|9|UNIFIcategory=Security proto=UDP dpt=6883 act=allowed UNIFIpolicyName=P2P UNIFIdirection=outgoing UNIFIsrcClientHostname=nas UNIFIipsSignature=ET P2P BitTorrent DHT announce_peers request ...`
2. **Wazuh's syslog pre-decoder** splits off the date and sender. Because the line
   contains `CEF:`, Wazuh treats `CEF` as the program name and passes on `0|Ubiquiti|...`.
3. **The decoder** (`config/wazuh_cluster/decoders/unifi_decoders.xml`) turns
   `key=value` pairs into fields such as `unifi.direction` and `unifi.ips_signature`.
4. **The rules** (`config/wazuh_cluster/rules/unifi_rules.xml`) decide the alert level.
5. Alerts of **level 3 and higher** are stored and shown in the Wazuh dashboard and Grafana.
   Lower levels are not stored as alerts.

## 2. Alert levels used here

| Level | Meaning | Example |
|---|---|---|
| 3 | Recorded for history, no attention needed | Torrent traffic, Wi-Fi client connected |
| 5–7 | Worth a look when you have time | Admin login, known-bad IP knocking, volume spike |
| 8–10 | Investigate | IPS blocked an attack, attack got through from outside, device talked to a known-bad IP |
| 11–12 | Act now | Your own device triggered an attack signature, honeypot touched, brute force |

## 3. The decoder

One parent decoder recognises UniFi lines; many small "sibling" decoders each pull
out one field. A sibling simply does nothing when its key is missing.

| CEF key | Wazuh field | Notes |
|---|---|---|
| header | `unifi.product`, `version`, `event_id`, `event_name`, `severity` | `event_id` 200 = Threat Detected, 201 = Threat Detected and Blocked |
| `src` / `dst` / `spt` / `dpt` / `proto` | `srcip`, `dstip`, `srcport`, `dstport`, `protocol` | **Often missing** for your own devices (see below) |
| `act` | `unifi.action` | `allowed` in Notify mode |
| `UNIFIcategory` / `UNIFIsubCategory` | `unifi.category` / `unifi.subcategory` | |
| `UNIFIipsSignature` / `UNIFIipsSignatureId` / `UNIFIrisk` | `unifi.ips_signature` / `ips_signature_id` / `risk` | |
| `UNIFIdirection` | `unifi.direction` | `incoming` (from internet) or `outgoing` (from your LAN) |
| `UNIFIpolicyName` / `UNIFIpolicyType` | `unifi.policy_name` / `policy_type` | e.g. `P2P`, `CINS Army Reputation List` |
| `UNIFIsrcClientHostname` / `Alias` / `Mac` / `Model` | `unifi.src_client_hostname` / `_alias` / `_mac` / `_model` | **Who on your LAN** caused it |
| `UNIFIdstClient…` | `unifi.dst_client_…` | |
| `UNIFIsrcZone` / `UNIFIdstZone` | `unifi.src_zone` / `dst_zone` | `Internal` / `External` |
| `deviceInboundInterface` / `deviceOutboundInterface` | `unifi.in_interface` / `out_interface` | the network (VLAN) name |
| `UNIFIdstDomain`, `UNIFIsrcRegion`, `UNIFIdstRegion`, `app` | `unifi.dst_domain`, `src_region`, `dst_region`, `app` | |
| `msg` | `unifi.msg` | human text |
| `Source IP: x.x.x.x` inside `msg` | `srcip` | UniFi OS admin logins only |

**Important:** UniFi Network 11.x usually sends the device *name and MAC* instead of `src=`
for devices on your LAN. Rules therefore look at `unifi.direction` and
`unifi.src_client_hostname`, not only at `srcip`.

## 4. The rules (IDs 100200–100299)

Wazuh builds a tree: a rule with `<if_sid>X</if_sid>` is only tried after rule X matched.

> **Gotcha:** among the child rules of one parent, Wazuh tries the **highest level
> first**, not the first in the file. So a general level 12 rule would win over a
> specific level 3 rule. That is why rules 100217 and 100215 carry an extra
> "exclude" condition for P2P and reputation-list signatures.

### Intrusion detection tree

```
100200 (3)  any UniFi CEF event
 └─ 100210 (6)  category Security
     ├─ 100211 (8)  IPS signature + "Blocked"                         ← Notify and Block mode
     │    ├─ 100213 (11) …and risk high/critical
     │    └─ 100214 (10) 10+ blocks from the same srcip in 5 min
     └─ 100212 (10) IPS signature + "Detected", not blocked            ← Notify mode
          ├─ 100217 (12) direction outgoing, NOT P2P, NOT reputation list  → your device may be infected
          ├─ 100215 (12) srcip in a private range, NOT P2P, NOT reputation (older UniFi sends src=)
          ├─ 100218 (10) reputation list + outgoing  → your device talked to a known-bad IP
          ├─ 100219 (6)  reputation list + incoming  → known-bad IP reached your network
          └─ 100216 (3)  signature starts with "ET P2P " or "GPL P2P "  → torrent traffic (expected)
               └─ 100222 (7)  150+ P2P detections in 10 min (fires at most once per hour)
```

100216, 100218 and 100219 also apply to blocked events (they list both 100211 and 100212).
An incoming attack that is *not* P2P and *not* a reputation hit stays at **100212, level 10**.

"Reputation list" means the signature text matches:
`poor reputation`, `block listed`/`blocklisted`, `dshield`, `cins `, `spamhaus`,
`compromised`, `tor exit/relay/known`. The same list is written in four places
(100218, 100219, and the exclude lines of 100217 and 100215): **change all four together.**

### Why these levels (December 2026 data)

In 3 days UniFi reported 3,291 detections in Notify mode. Before this change every one
was level 12. Breakdown:

| What | Count | Now |
|---|---|---|
| BitTorrent from the NAS (your own torrent client) | 3,269 | 100216, level 3 |
| Known-bad IPs hitting the NAS torrent port, incoming | 17 | 100219, level 6 |
| NAS contacting known-bad IPs, outgoing (most likely torrent peers) | 5 | 100218, level 10 |

P2P volume was at most 27 per 10 minutes and 93 per hour, so the spike rule 100222 uses
150 per 10 minutes. Replaying all 3,291 real events through `wazuh-logtest` gave no
level 12 alerts at all.

### Other UniFi rules (unchanged)

| Rule | Level | Fires on |
|---|---|---|
| 100201 | 3 | Test syslog message |
| 100220 / 100221 | 12 | Honeypot touched (needs a honeypot set up in UniFi) |
| 100230 / 100231 | 4 / 10 | Firewall block / 30+ different ports from one source in 60 s (scan) |
| 100240 / 100245 | 5 | Admin access (new and old UniFi OS message formats) |
| 100241 | 5 | Admin activity category |
| 100242 / 100243 | 9 / 11 | Failed admin login / 5 in 5 min. Also hooks stock rule 2501 |
| 100244 | 7 | Console opened remotely (unifi.ui.com) |
| 100250 | 7 | UniFi device offline / disconnected |
| 100260 | 3 | Wi-Fi client connected / disconnected / roamed |

Related: `rules/macos_rules.xml`, rule 100300 (level 0): ignores rootcheck's
"Port '55555'(tcp) hidden" because macOS reserves that port itself.

## 5. Common changes

**Stop treating P2P as normal** (e.g. if you remove the torrent client): raise the
level of 100216 from 3 to 8.

**Ignore one noisy signature:** add a level 0 rule under 100212:

```xml
<rule id="100223" level="0">
  <if_sid>100212</if_sid>
  <field name="unifi.ips_signature_id">2010144</field>
  <description>Ignored: (why)</description>
</rule>
```

Remember the gotcha in section 4: a level 0 rule is tried *last*, so it only wins if no
higher-level child matches. For a signature that would otherwise hit 100217 or 100215,
add it to their exclude line instead.

**Switch UniFi to "Notify and Block":** events then arrive as event 201 "Blocked" and go
through 100211. 100216/100218/100219 still apply. Be aware: blocking P2P would stop your
torrent client unless you add a Detection Exclusion in UniFi.

## 6. Test and deploy a change (step by step)

All commands run on the NAS in the deployment folder.

1. **Edit** the file in the repo, then copy it to the NAS **without breaking the mount**.
   The container mounts single files; `sed -i` or editors that write a new file break that
   link. Overwrite in place instead:
   ```bash
   cat > config/wazuh_cluster/rules/unifi_rules.xml < /path/to/new/unifi_rules.xml
   ```
2. **Check the syntax** (does not touch the running engine):
   ```bash
   docker exec wazuh-manager /var/ossec/bin/wazuh-analysisd -t </dev/null && echo OK
   ```
3. **Try real lines** with the test tool. It reads the files fresh each time; the live
   engine is not affected. Paste one raw line (from `archives.log`, without the first
   five words) per line:
   ```bash
   docker exec -i wazuh-manager /var/ossec/bin/wazuh-logtest
   ```
   Check `id:` and `level:` in "Phase 3". Run it alone: a command before it in the same
   SSH call can swallow its input.
4. **Go live** (agents and syslog pause for ~30 seconds):
   ```bash
   docker exec wazuh-manager /var/ossec/bin/wazuh-control restart
   ```
5. **Watch new alerts**: Wazuh dashboard → Threat Hunting → Events, filter `rule.groups:unifi`.

Raw events (before rules) are in `/var/ossec/logs/archives/archives.log` inside the
manager, but only while `ARCHIVE_ALL_EVENTS=yes` in `.env`.

## 7. Grafana (dashboard "UniFi security")

| Panel | Query |
|---|---|
| IPS blocked | `rule.id:(100211 OR 100213 OR 100214)` |
| IPS alerts level 10+ (not P2P) | `rule.groups:unifi_ips AND rule.level:>=10 AND NOT rule.id:100216` |
| Internal devices flagged | `rule.id:(100215 OR 100217 OR 100218 OR 100220 OR 100221)` |
| IPS events over time | three lines: P2P (100216), known-bad IPs (100218/100219), the rest at level 8+ |
| Top sources / signatures / destinations / ports | IPS events except P2P |

The dashboard file is `config/grafana/dashboards/unifi-security.json`; Grafana reloads
it automatically. When you add or renumber a rule, search this file for the old ID.

Alerts stored **before** 2026-12-15 13:49 keep their old rule (100212/100215, level 12).
They age out of the dashboards and are deleted after the retention period.
