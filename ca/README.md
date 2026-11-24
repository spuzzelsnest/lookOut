# Home CA tools

Server certificates from your home root CA (on `<CA_HOST>`). Settings: `ca/.env`
(copy [`.env.example`](.env.example); not committed).
The private key is created on the host that uses it and never leaves it; only the CSR
travels to the CA.

| Step | Where | Command |
|---|---|---|
| 1. Key + CSR | target host | `bash make-csr.sh -n NAME -s "DNS:NAME.home.arpa,IP:<host-ip>"` |
| 2. Sign | `<CA_HOST>` (sudo) | `sudo bash sign-cert.sh NAME.csr` → `NAME.crt` |
| 3. Install | target host | depends on the service |

`make-csr.sh` checks every name against the CA's **name constraints** first (CA certificate
from `-c` or `CA_CERT_LOCAL`). Example of a constrained home CA:

| Type | Allowed |
|---|---|
| DNS | `*.home.arpa`, `*.local`, `*.localdomain` |
| IP | your LAN ranges, e.g. `192.168.0.0/16`, `127.0.0.0/8` |

A bare host name such as `nas` is then **not** allowed; use `nas.home.arpa` or `nas.local`.

`sign-cert.sh` options: `-o out.crt`, `-d days` (max 825, Apple's limit for TLS),
`-c ca.crt`, `-k ca.key` (only needed when the CA key is passphrase-protected; otherwise
it is found by matching the CA certificate).

Keep a list of issued certificates and expiry dates in your `SITE.md`.
