# Client admission primitives

The admission helpers provide address buckets, Redis-backed fixed-window counters and gradually replenished global limits for file and text-secret creation.

When `OKURU_TRUSTED_PROXY_CIDRS` is unset or empty, client-provided forwarding headers are ignored. The distributed `.env.dist` configures `127.0.0.1/32` for a local reverse proxy; remove or change that value if it does not match your deployment. List only reverse proxies known to overwrite or append the actual client's address to `X-Forwarded-For`. Use explicit `/32` or `/128` proxy addresses, never untrusted client ranges. Validate the deployed proxy's forwarding behavior before enabling trust: a trusted proxy that forwards an unmodified header makes its value forgeable. Malformed configuration and forwarded chains fail closed. IPv6 client addresses are grouped by `/64` for admission; logs retain the validated full address.

The small-body and ZIP download budgets return HTTP 400 when a trusted
proxy supplies an invalid forwarding chain. A trusted proxy that supplies
no forwarding header still uses the shared budget.

## Direct Apache reverse proxy

The following is an example for a topology where external visitors connect **directly** to Apache and Apache alone proxies to Okuru on `127.0.0.1`. It is not suitable as written for a CDN, load balancer, another proxy in front of Apache, or a deployment where another local process may reach Okuru. Inspect the effective virtual-host, included files, Apache version and loaded modules first. In particular, `mod_remoteip` can replace Apache's client address from an inbound header; an unsafe `RemoteIPHeader` configuration can therefore falsify the value forwarded to Okuru. Confirm that `RemoteIP*`, `RequestHeader` and `ProxyAddHeaders` directives from all included configurations have the intended effects before any change.

With `mod_headers` loaded and the deployment's request processing verified, a reviewed virtual-host configuration can remove inbound client-supplied forwarding values before proxying, while asking Apache to append the address it actually sees:

```apache
RequestHeader unset X-Forwarded-For
ProxyAddHeaders On
```

Verify the deployed `mod_proxy_http2` version actually adds the address for the configured `h2://` backend; the Apache 2.4.65 implementation does this, but its behavior on another distribution or configuration must be checked independently. Do not rely on a forwarded header merely because it is present. Validate syntax with `apache2ctl configtest` before applying a reviewed configuration, and verify behavior against the actual running proxy. Sources: [mod_headers](https://httpd.apache.org/docs/2.4/mod/mod_headers.html#requestheader), [mod_remoteip](https://httpd.apache.org/docs/2.4/mod/mod_remoteip.html), and [Apache 2.4.65 HTTP/2 proxy implementation](https://github.com/apache/httpd/blob/2.4.65/modules/http2/h2_proxy_session.c).

Only after that verification, an operator may explicitly set the immediate Apache peer in Okuru's service environment, for example:

```dotenv
OKURU_TRUSTED_PROXY_CIDRS="127.0.0.1/32"
```

If Apache actually connects over IPv6 loopback, `::1/128` must be considered separately. Restart the Okuru service after changing its environment. Trusting loopback authenticates an address, not an Apache process: **any local process that can reach the backend using the trusted address can forge the header**. Restrict backend access through appropriate process/network isolation or an authenticated proxy connection; a firewall for external traffic alone does not authenticate local processes.

Enabling this variable changes **both** the client address recorded in the request/action logs and the identity used for upload and rate-limit admission. Validate the effect on client and shared budgets before production use. Check at least one request from a known external IPv4 client and, where applicable, IPv6; compare `client_ip` with the independently known egress address while `peer_ip` remains the Apache address and `client_ip_source` is `forwarded`. Repeat with a deliberately forged inbound `X-Forwarded-For` header: the logged client must still be the actual test client's address, not the injected value. Avoid sending tokens or secrets during this test. A VPN, NAT, network relay or upstream gateway may legitimately mean the observed IP differs from a user's device address.

Without independently trusted forwarding, a loopback, private, link-local or carrier-grade NAT identity may represent multiple visitors. File and text-secret creation therefore apply only the replenishing global limit to those requests. Neither treating a proxy as a shared identity nor replenishing a global budget ensures fairness between visitors.

Fixed-window counters expire after their window. Global creation limits replenish against Redis server time and their state expires once the burst is fully replenished. Both use the configured Redis database and prefix. Atomic admission bounds accepted creations and growth of per-client counter keys. A SHA-256 digest rather than a raw address is used in the key. This is pseudonymisation, not anonymity: an IPv4 address may be guessed from its hash. Redis errors fail admission closed.

## Creation budget rollout

Configure the same burst and refill settings on all workers sharing a Redis database and prefix. Before changing versions or these settings, drain in-flight creations and stop old writers, then start the workers with consistent values. Old and new application versions use separate global state, so mixed versions would not enforce one shared allowance. Leave the old global keys to expire. Do not clear existing share records or per-client counters.

A restricted Redis ACL must permit the configured key prefix and the commands used by the limiter, including `TIME`, `GET`, `SET`, `PTTL` and rollback `DEL` through the Lua script. File creation also uses `HMGET` and `HSET` for prepared sessions. Monitor HTTP 429 responses and Redis availability alongside disk and key-count capacity. See [file creation admission](file-creation-admission.md) and [Redis capacity for secret creation](redis-capacity.md).

## Security observations

`[SECURITY]` records are advisory observations, not proof of an attack. Okuru reports requests matching a small fixed set of sensitive endpoint patterns without recording the requested path, and unusually high HTTP request rates of 100 requests from a public client address or IPv6 /64 in a 10-second fixed window, or 1,000 requests overall in such a window. These thresholds include legitimate traffic and are not an intrusion prevention system or a reliable diagnosis of distributed denial of service. Okuru cannot observe traffic blocked before it reaches the application.

Counters and alert throttles are local to each process, not shared across instances. Source state is capped at 2,048 entries per window; further new sources are not counted individually until the next window. Fixed windows may miss a burst split across a boundary. Each alert kind is emitted at most once every 30 seconds per process. The `suppressed` field records the number of alerts suppressed since the previous emitted record of that kind; it is not a request count. Unvalidated, local and non-public addresses are not attributed as public visitors. A valid client address requires the trusted-proxy boundary described above, and aggregate alerts do not attribute the total to the request that happened to cross the threshold.


## Automatic local country lookup

Okuru downloads the DB-IP Country Lite MMDB automatically in the background and stores an immutable, validated snapshot under the service user's cache directory. The database is never looked up through a remote API: IP addresses of visitors remain local to the server. Downloading the whole database exposes the server's own public IP to DB-IP. A failed or unavailable update leaves the last valid database in place; country data is marked unavailable until one is loaded. Private, loopback, selected non-globally-reachable special-use and unvalidated addresses are never assigned a country.

Before replacing a snapshot, Okuru checks the compressed and decompressed sizes, MMDB structure, database type, IP version, build timestamp and whether the update would roll back the current data. It also compares both MD5 and SHA-1 of the decompressed database with the values published for that exact release on the official DB-IP download page. If either value is absent, ambiguous or different, the update is rejected and the previous valid snapshot remains in use. The HTTPS connection verifies the server certificate. These checks do not constitute a publisher signature: the database and checksums come from the same provider, and MD5 and SHA-1 are not suitable for proving authenticity against a determined attacker. The cache's locally calculated SHA-256 identifies the downloaded bytes; it is not an independent publisher checksum. If no valid database has ever been installed, country lookup remains unavailable until a valid download succeeds.

Country is an estimate for the observed IP, not proof of a person's location or identity. VPNs, proxies, mobile networks, database coverage and stale allocations can cause inaccuracies. `client_country_code` uses ISO alpha-2, and `client_country_name` is a French name when available, otherwise English. The `geoip.database_loaded` event records the database build time.

IP Geolocation by [DB-IP](https://db-ip.com), using DB-IP Country Lite under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The database is obtained without modifications from the provider and its country fields are used in audit logs.
