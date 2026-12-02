# SentinelX Kuroko

**Connection Log Classification Engine — Architecture (Handover Doc)**

> 中文版本：[README_CN.md](README_CN.md)

This repository holds two independent but structurally symmetric Python scripts that perform
security classification on connection logs from an IDC fleet.
This document lets a future maintainer (human or AI) understand the design without reading
all the code.

## 0. Where this repo sits in SentinelX

**SentinelX as a whole is not open source.** To avoid confusion, the project has been split into
two separate repositories, and **only SentinelX Kuroko — this repository — is open source**:

| Component | Responsibility | Status |
|---|---|---|
| **SentinelX Misaka** | Data collection and network control: raw data acquisition, traffic interception, website blocking, connection logging, and other related security functions | **Closed source** |
| **SentinelX Kuroko** (this repo) | The log analysis algorithm that classifies the collected connection logs | **Open source** (CC BY-NC 4.0) |

Kuroko consumes the connection logs that Misaka produces, but it has no dependency on Misaka's
code: it reads plain text snapshots off disk (see §3) and is fully runnable on its own.

### Versioning

Because of the split, the previous unified version numbers no longer apply. **Misaka and Kuroko now
keep independent version histories, both restarting from `v1.0.0`.** The two version numbers are
unrelated and are **not** expected to stay in sync — each repository follows its own development and
release cycle.

**Current version of this repository: Kuroko v1.3.0** (see §12 for the changelog).

## 1. What problem it solves

Every node in the fleet exports two "connection log" snapshots per day (last 24 hours):
- **Successful connections** (info): the TCP session was actually established.
- **Failed connections** (warning): the connection attempt failed.

The raw logs are already aggregated as `origin (internal source IP) → destination (host:port) → hit count`.
The engine's job: pick out **large-scale scanning / port probing / botnet behavior / P2P**, while
**avoiding false positives on legitimate traffic** as much as possible. The key case: customer-operated
REALITY proxy nodes generate heavy traffic to big-brand domains such as visa.cn / qualcomm.cn for SNI
camouflage — these must never be flagged as threats.

## 2. The two scripts

| Script | Handles | Distinctive traits |
|---|---|---|
| `classify_logs.py` | Failed connections (`warning_*`) | High-risk port set **excludes** 22 |
| `classify_info_logs.py` | Successful connections (`info_*`) | High-risk port set **includes** 22 (success = already got in, more serious); adds an `xref` axis that cross-references the same-date warning results; thresholds are tighter in the success context |

Both share the same parsing, cross-day correlation, fleet suppression, and report rendering logic
(each keeps its own copy so the files stay standalone).
`classify_info_logs.py` does `import classify_logs` to reuse the warning engine for cross-referencing.

## 3. Input

Each node produces one 24h snapshot per log kind per day (this is the SentinelX Misaka side of the
system), already aggregated as
`origin (internal source IP) → destination (host:port) → hit count`. The engine auto-discovers every
available date and loads them all; no arguments needed. Any log source that emits the same aggregated
text format works — Misaka is not required to run Kuroko.

One quirk of the upstream export matters algorithmically: it strips out any single destination
accounting for ≥75% of an origin's traffic, labelling it "high-frequency noise". `effective_dests()`
**puts that destination back before detection runs** — otherwise an entire telnet flood written off
as noise would be missed wholesale — without changing the semantics of the total count.

### Timestamp field (added 2026-07-29, optional)

Destination lines with ≥2 hits may carry a trailing timestamp suffix
`[t first~last avg=<mean interval> secs=<distinct seconds hit>]`, for example:

```
  www.visa.cn:443: 1485  [t 00:00:30~23:59:48 avg=58.2秒 secs=1484]
```

`DEST_RE` matches it with an **optional** non-capturing suffix group, so lines with and without the
field both parse. The four parsed values are normalised to seconds and stored on
`Dest.first_s / last_s / avg_sec / distinct_secs` (`None` for the old format and single-hit lines).
`first_s/last_s` feed the single-domain connection storm axis (§5.6), which computes a sustained rate
as `count ÷ (last − first)`. `avg_sec` and `distinct_secs` currently **feed no threshold**: `avg_sec`
only enriches the `openai_auth` axis's reason text (verified against real data — ordinary users' auth
requests are frequently small bursts within a few seconds too, so treating "burstiness" itself as a
signal would cause false positives); `distinct_secs` was the sole input to the v1.1.0 domain
concurrency axis, which was overturned and rewritten in v1.2.0 (see §5.6) — the field is still parsed
but no longer read.

> Be careful when editing this regex: old-format lines survive only because the suffix group is
> optional (`(?:...)?`). If the upstream format changes again and the suffix stops matching outright,
> `parse_file` will **silently drop the whole line** rather than raise. Always run `parse_file` over a
> day of fresh data and spot-check `by_port` / `domain_counts` — do not just check that the script
> exits without an error.

## 4. Severity model

```
CLEAN  <  INFO  <  WATCH  <  SUSPICIOUS  <  MALICIOUS
```
- **INFO** (added 2026-07-31, one tier below WATCH): an exploratory / observational verdict. It is
  **never "a suspected threat that got demoted"** — the rule is designed to be informational only and
  carries no security concern. Currently only `domain_scatter` (domain destinations too scattered)
  uses this tier. It gets its own section in the reports rather than being mixed into WATCH, so that
  "verified across days and genuinely demoted" (WATCH) is not confused with "not a threat signal at
  all" (INFO).
- **WATCH**: matched a suspicious rule, but cross-day analysis judged it "stably recurring = resident
  automation / ops tooling", or other evidence supports a benign reading (e.g. the `openai_auth`
  axis's cross-day real-usage verification). Benign, but kept visible; excluded from the threat alert
  list.
- Only **IPv4 destinations** participate in the horizontal/vertical port-scan axes and most other
  threat judgments; **domain destinations are inherently immune to those axes** → this is the
  structural reason REALITY's borrowed SNI is never falsely flagged. There are exactly three
  exceptions: `openai_auth` (§5.4), `domain_storm` (§5.6), and `mining` (§5.9). `openai_auth` and
  `mining` act only on precisely enumerated domain lists; `domain_storm` judges *sustained rate*
  rather than *which domain was visited*. All three were validated against real data as not harming
  REALITY — the overarching principle that domains are immune to scan-type judgments is unchanged.

## 5. Single-day detection axes (compute each day's base severity first)

1. **Horizontal high-risk port scan**: one origin hits N unrelated public IPs on the same high-risk port.
   - Threshold `(suspicious, malicious)` = number of distinct target IPs. Default `(5,20)`;
     port 22 in the info context is specially tuned to `(8,25)`; 6667/6697/5432 use `(8,25)`;
     7001 uses `(20,40)` (rationale below).
   - High-risk port set: telnet (23/2323), RDP (3389), SMB (445), 1433/3306/6379/135/139/21/5900/8291/
     37215/52869/7547/1900 (info additionally includes 22), plus these added in v1.2.0:
     **2375/2376** (Docker unauthenticated RCE), **4444** (Metasploit), **5601** (Kibana),
     **7001** (WebLogic), **9200** (Elasticsearch), **11211** (memcached), **2181** (ZooKeeper),
     **5984** (CouchDB), **623** (IPMI/BMC), **6667/6697** (IRC — common botnet C2),
     **5432** (PostgreSQL).
   - **`SHAREABLE_HIGH_RISK_PORTS` (new in v1.2.0)**: 7001/5432/6667/6697/5601/9200/2181/5984 are
     genuine attack surface, but they **also have legitimate multi-customer shared uses** (app
     control panels, managed databases, IRC servers, proxy backends), so they **do** participate in
     fleet-shared suppression (§7.2). Ports that normal business would never dial at all
     (telnet/RDP/SMB/Docker) still do not.
   - > **Do not add 27017 (MongoDB) to the high-risk set.** It also falls inside the Steam /
     > Source-engine game server port range 27015–27030. An origin was rated malicious over it
     > ("27017 successfully connected to 53 unrelated public IPs"), but it was hitting the **entire
     > 27015–27098 range** with every target inside Valve's netblocks — it was playing Steam.
     > **Before adding any high-risk port, confirm it does not sit inside a port range commonly used
     > by games / P2P / proxies**, or it will produce false positives on any dataset full of consumer
     > traffic.
2. **Vertical single-target port scan**: one origin knocks on N ports ≤1024 on **the same** IP (nmap style).
   - Thresholds: warning `(10,20)`, info `(8,15)`.
   - `COMMON_SERVICE_PORTS` (80/443/53/22/853/993…) are excluded from the count, so hitting a CDN on
     80+443+853 is not mistaken for a scan.
3. **P2P/BitTorrent**: ≥3 distinct IPs matching BT-characteristic ports (6881-6889/6969/1337/51413…).
   This is a **classification tag** (ToS concern), not a security severity.
4. **OpenAI/ChatGPT auth abuse (account-registration bots / token farms)**: on a given day, auth domain
   (auth.openai.com etc.) hits ≥ `OPENAI_AUTH_MIN_HITS` (300), and product domain
   (chat.openai.com / api.openai.com etc.) hits account for ≤ `OPENAI_USAGE_MAX_RATIO` (5%) of the
   combined "auth + product" total → SUSPICIOUS. This is a **ratio-based** judgment rather than an
   absolute count: even a legitimate user behind a proxy/relay with heavy volume still sends far less
   auth traffic than actual product usage; repeatedly running the auth flow while barely touching the
   product itself is the account-farm signature. This is **one of the two axes that count domain
   destinations** (the other is domain concurrency, §5.6; every other axis counts bare IPv4 only), and
   it applies solely to those two explicitly enumerated domain allowlists, so it does not affect the
   overall REALITY/SNI domain exemption design.
   It does not participate in the novelty/streak escalation applied to `horiz`/`vert` inside
   `apply_cross_day` (the auth domains are a fixed handful, so there is no "target set" whose newness
   could be compared).
   - **Cross-day real-usage verification (added 2026-07-31)**: `apply_cross_day` routes this axis
     through its own branch — it checks whether the same `(node, origin IP)` ever recorded
     ≥ `OPENAI_CROSSDAY_USAGE_MIN` (50) product-domain hits on **any other loaded date**. If so, the
     verdict is demoted to `final_sev = WATCH` and `repeat_note` records exactly which day and how
     many hits, explaining that a low product share on this particular day more likely means "only
     refreshed a token, didn't chat" than an account farm. Otherwise the original SUSPICIOUS stands.
   - **Motivation**: a real false positive was observed — one origin had 390 auth hits and 0 product
     hits on a single day, matching the trigger exactly, yet the same origin had 1777 genuine
     chatgpt.com hits on another day. That is a normal heavy user who happened not to chat that day,
     not a registration bot. By contrast, the confirmed real bot was 100% auth on every single day it
     appeared, never touching a product domain on any day. The two patterns separate cleanly once you
     look across days; judging each day independently cannot tell them apart.
   - This verification **only looks at whether the product was genuinely used on other days; it leaves
     the two single-day thresholds untouched** (300 and 5% are unchanged).
5. **Domain destinations too scattered**: on a given day the number of distinct domain destinations is
   ≥ `DOMAIN_SCATTER_MIN_DISTINCT` (300), and no single domain exceeds `DOMAIN_SCATTER_MAX_TOP_SHARE`
   (10%) of "all domain hits" → judged **INFO** directly (changed from WATCH to INFO on 2026-07-31, and
   given its own section in the reports — this rule is exploratory by nature and does not represent a
   cross-day-verified threat demotion, so mixing it into real WATCH entries was misleading). Calibrated
   on the full dataset: median distinct-domain count is 7, p90 ≈ 251, p95 ≈ 539; this axis sets its
   threshold around p90. Hits are usually one of two things: shared proxy/relay nodes carrying traffic
   from many different real users (benign), or bulk probing / automated access across many domains.
   Likewise it only applies to domain destinations and does not affect the REALITY/SNI domain exemption;
   it does not participate in cross-day streaks.
6. **Single-domain connection storm (rewritten in v1.2.0, replacing v1.1.0's "domain concurrency
   anomaly")**: the criterion is **sustained rate**, `rate = count ÷ (last − first)`. All three
   conditions must hold: daily hits ≥ `DOMAIN_STORM_MIN_HITS` (150), span
   ≥ `DOMAIN_STORM_MIN_SPAN_SEC` (20s), and `rate` ≥ `DOMAIN_STORM_MIN_RATE` (2.0 hits/sec)
   → SUSPICIOUS. Stacking the three thresholds eliminates ordinary browsing, telemetry, keepalives,
   and REALITY heartbeats, leaving only genuine retry storms / brute force / API hammering.

   > **⚠️ The v1.1.0 rule was overturned — do not go back to `count ÷ distinct_secs`.** The old rule
   > used that ratio as a "concurrency" measure with a 2.0 threshold and claimed "the ratio never
   > exceeded 1.833 in testing". That calibration used only two days of data and collapsed completely
   > on the following 25 days: **this single axis produced 2166 findings, 87% of all findings**
   > (every other axis combined produced 321), hitting domains like www.google.com,
   > cp.cloudflare.com, apple.com, netflix.com, and browser.events.data.microsoft.com.
   >
   > Root cause: `count ÷ distinct_secs` does not measure burstiness at all — it measures **how many
   > connections the client opens per event**. In the data the ratio is frequently exactly 7.00
   > (21/3, 28/4, 35/5, 399/57…), which is precisely the browser's 6+1 per-host connection pool — a
   > property of the network stack, not of behaviour. It is completely insensitive to time span:
   > `browser.events.data.microsoft.com` with 316 hits spread over **22 hours** (4.3 min mean
   > interval, one connection each for IPv4/IPv6 → ratio 2.14) and a subdomain of a personal site with 399 hits
   > crammed into **61 seconds** (one every 0.15s) were treated identically. Switching to rate
   > separates them by three orders of magnitude (0.004 vs 6.5 hits/sec).

   - **Explicitly not done**: no "multi-domain scanning/enumeration" rule (one origin touching a large
     number of distinct domains in a short window). Testing showed that pattern is indistinguishable,
     on the temporal-clustering dimension, from "open one ad-heavy web page and dozens of third-party
     tracking domains load at once" (real samples turned out to be Feishu / WeChat / Ziniao Browser and
     other ordinary office traffic). Shipping it would have burned normal heavy users, so it was
     dropped.
7. **xref (info only)**: the warning engine already flagged this (node, origin) as a threat on the same
   date → corroborating evidence in the success log. **The direction is one-way**: info consults
   warning, warning never consults info. In testing, the same origin was rated CLEAN on the warning
   side and MALICIOUS on the info side.
8. **Multi-port horizontal scan (new in v1.2.0, port-agnostic)**: the horizontal axis only looks at the
   high-risk port allowlist and the vertical axis only at ports ≤1024, so neither covers the most
   common scanner behaviour of all — sweeping an entire netblock with a custom port list. This axis
   ignores what the ports are and looks only at **shape**:
   - First derive the "reused port" set = ports seen on ≥ `MULTIPORT_PORT_MIN_IPS` (3) distinct IPs
     (excluding `COMMON_SERVICE_PORTS`, `TORRENT_PORTS`, and fleet-shared destinations);
   - then count how many target IPs were hit on ≥ `MULTIPORT_MIN_PORTS` (3) of those reused ports;
   - that count ≥ `MULTIPORT_SUSPICIOUS` (warning 8 / info 6) → SUSPICIOUS,
     ≥ `MULTIPORT_MALICIOUS` (warning 20 / info 15) → MALICIOUS. Participates in cross-day
     novelty/streak.

   **P2P is not caught**: BT peer ports are random and are not reused across peers, so no "reused
   port" set can form — the axis simply never fires on it.

   > **⚠️ Those four parameters alone produce heavy false positives; the four noise filters below are
   > mandatory.** On a fleet whose business is **predominantly proxy traffic**, "one origin connecting
   > to many IPs on many non-standard ports" is inherently ambiguous — it is simultaneously the shape
   > of a scanner and the shape of a proxy client. Three classes of benign traffic were caught:
   > - **Port-mapping gateways**: each gateway IP owns its own **contiguous** port block
   >   (8531-8541, 8561-8573, 8621-8630), one port per backend exit;
   > - **Proxy subscription nodes**: ports not contiguous, but each `(IP, port)` is hit hundreds of
   >   times across many hours — a sustained relationship, not probing;
   > - **Cloudflare clients**: all targets in 104.17-19.x on CF's official alternate ports
   >   2052/2053/2082/2083/2086/2087/2095/2096/8880.
   >
   > **Measures that were tried and did NOT work (all empirically tested — do not repeat)**: share of
   > "core" ports across targets, mean pairwise Jaccard of per-target port sets, and /24 clustering of
   > target IPs. Real scans and proxy pools **overlap completely** on all three — one proxy pool
   > scored a Jaccard of 0.329, squarely inside the real scans' 0.297–0.392 range, and one gateway
   > cluster sat entirely within a single /24, more concentrated than the scanners.
   >
   > **What actually works is port semantics**: scanners probe exploitable services
   > (2375/2376/3389/4444/5601/6697); proxy pools use arbitrary mapped ports (8501-8700,
   > 20004-20129, 30804-30845). Hence four filters:
   >
   > | Parameter / condition | Effect |
   > |---|---|
   > | `MULTIPORT_MAX_HITS` (5) | An `(IP, port)` hit more than this = sustained relationship, not probing — excluded |
   > | `MULTIPORT_MAX_RUN` (5) | Longest contiguous run in one IP's port set reaching this = port-mapping gateway — whole host excluded |
   > | `MULTIPORT_MIN_HIGHRISK` (2) | The reused port set must contain at least this many `HIGH_RISK_PORTS` (global semantic anchor) |
   > | Per-host anchor | Each target IP must **itself** be hit on ≥1 `HIGH_RISK_PORTS` |
   >
   > **That last per-host anchor is not optional.** With only the global check, one false positive
   > slipped through: an origin had touched 7001/9200 **elsewhere**, which effectively issued a permit
   > for its entire Cloudflare fan-out — while none of those CF targets carried a single high-risk port.
   >
   > With all four in place, 10 manually reviewed cases separate **100% correctly**: all 4 real scans
   > retained and still far above the malicious line, all 6 proxy pools excluded; finding counts
   > dropped from 36→8 (warning) and 127→6 (info).
9. **Mining pool domains (new in v1.2.0)**: same family as `openai_auth` — substring matching against a
   precise signature list (`MINING_DOMAIN_HINTS`: stratum / nanopool / minexmr / f2pool / ethermine,
   etc.). Split into **two tiers by shape**:
   - Hits landing on `MINING_STRATUM_PORTS`
     (3333/4444/5555/7777/8888/9999/14444/45700/3032/1234), or a single domain with
     ≥ `MINING_SESSION_MIN_HITS` (50) hits → `mining`, **SUSPICIOUS** (this machine is mining);
   - Sparse contact on 80/443 only → `mining_web`, **INFO** (somebody opened a mining pool's website
     or their own pool dashboard in a browser).

   > The split was forced by real data: the first version rated any match SUSPICIOUS with no hit
   > threshold, and all 23 findings turned out to be 443-port, single-digit-hit visits to
   > www.f2pool.com / static.f2pool.com and similar **marketing sites** (one origin checked it almost
   > daily, like someone watching their own pool dashboard). Actual mining is a persistent connection
   > on a stratum port with hit counts in the thousands.

10. **Four scan axes added in v1.3.0** (`analyze_scan_shapes()`, shared verbatim by both engines; public
    IPv4 only). Previously the horizontal axis only looked at high-risk ports, the vertical axis only at
    ports ≤1024, and the multi-port axis excluded common service ports — so **scans on common ports
    (80/443/993…) and sequential scans of high ports were invisible**. All four axes key on structure
    (/16, /24, consecutive runs) rather than "many IPs": in this fleet the info-side daily fan-out on
    port 443 has p90=149 and p99=946, so raw IP counts would misfire constantly.

    | Axis | Criterion | Severity | Hits in 31 days |
    |---|---|---|---|
    | `mail_spray` | targets on 25/110/143/465/587/993/995 counted **by distinct /16**: ≥`MAIL_SPRAY_SUSPICIOUS`(40) / ≥`MAIL_SPRAY_MALICIOUS`(150) | SUSPICIOUS / MALICIOUS | 22 origin-days on info (6 origins) |
    | `cdn_probe` / `netsample` | one port, ≥`NETSAMPLE_MIN_IPS`(150) IPs, /24s÷IPs ≥0.9 (about one IP per /24), IPs÷/16s ≥8, ≥90% hit only 1-3 times | ≥80% inside Cloudflare ranges → `cdn_probe` **INFO**; otherwise `netsample` SUSPICIOUS | 10, all `cdn_probe` |
    | `subnet_sweep` | ≥`SWEEP_MIN_HOSTS`(150) hosts of one /24 on one port, ≥90% low-hit; non-public ranges and LAN-discovery ports excluded | SUSPICIOUS | 1 |
    | `portseq` | longest run of **consecutive** ports on one IP ≥`PORTSEQ_MIN_RUN`(200) / ≥`PORTSEQ_MALICIOUS_RUN`(1000), ≥80% hit only 1-2 times; not limited to ≤1024 | SUSPICIOUS / MALICIOUS | 4 on warning, 3 on info |

    Calibration pitfalls (all observed in real data):
    - **The mail axis counts /16s, not IPs**: a multi-account mail client reaches 80+ IPs of the
      Gmail/Outlook pools but never more than 16 /16s; a credential-stuffing tool reaches thousands.
      20-39 is a grey zone and is not reported.
    - **The /24 sweep threshold must stay above ~120**: one Apple 17.248.x /24 legitimately shows 117
      hosts, one Akamai /24 shows 110.
    - **`portseq` uses consecutive runs, not port totals**: thousands of high ports on one IP are mostly
      benign here — rotating proxy gateways (2356 ports, 5 days running), port hopping/P2P (10 fixed
      peers × 4000 ports, 3 days, longest run 1).
    - **Non-public ranges must be excluded**: NetBIOS (137) and LocalSend (53317) discovery leaking into
      the proxy sweeps all 254 hosts of 198.18.0.0/24 or 26.x — the exact shape of a subnet sweep.
    - **Timing only enriches the reason text; it is not a gate**: range-sampling scans put 90% of their
      targets inside a dozen seconds, which is strong corroboration, but upstream only timestamps
      destinations hit ≥2 times and scans are mostly single-hit (one case: 1611 of 1622 targets had no
      timestamp). App start-up and proxy-node latency tests also produce second-level bursts.
    - **`cdn_probe` only establishes "one-per-/24 batch probing of Cloudflare ranges"**; "picking a fast
      edge IP" is an inference (only 1 of 10 cases also showed the speed-test tool domain
      `cf.xiu2.xyz`). Ownership of 104.28-104.31 in the built-in Cloudflare table is unverified.

    **The same function also carries two non-scan axes, plus one cross-node linking step:**

    - **`proxyware` — bandwidth-resale / proxy-exit software**. Forbidden by the terms of service, so a
      **running client is MALICIOUS outright**. The criterion is the **client endpoint**, not the brand
      name: a brand's home page and the hosts only its client program contacts are different hostnames
      (e.g. `c1.traffmonetizer.to`, `api.packetstream.io`, `socket-prod.earn.fm:8443`,
      `quality.mysterium.network`; full list in `PROXYWARE_CLIENT_ENDPOINTS`).
      **Any hit on a client endpoint is MALICIOUS** — no count threshold, no manual review (operator's rule); brand site only, no client endpoint → `proxyware_site` INFO. No threshold, because
      traffmonetizer heartbeats are sparse (one origin ran 11 days at no more than 6 hits a day).
      **This is the most important finding of this release**: the credential stuffing caught by
      `mail_spray` lines up day by day with bandwidth-resale software — one origin was entirely normal
      for 14 days, reached 1100 mail /16s on the **same day** it first contacted traffmonetizer, and both
      vanished together 9 days later; a second origin under a different account started on the same day.
      The stuffing traffic is therefore most likely the software's **buyers** using the exit. Scan
      findings on the same day are annotated by `annotate_proxyware()` ("possibly relayed traffic").
      The list only holds **seller-side** clients: iproyal / webshare and the website and dashboard of
      dataimpulse are proxy *buyer* services and are excluded (for dataimpulse only its seller client endpoint
      `c1.dataimpulse.net` is listed); `l-cdn`, `theta`, `streamr`, `salad`, `meson` were tried and collide with
      many unrelated domains. **Grass and Gradient were removed from the list** (operator's call: too many false kills — they are
      browser extensions and show up sporadically on multi-user proxies and shared gateways). Unverified: the honeygain / pawns / repocket endpoints
      never appeared in the data and are written from public documentation.
    - **`p2p_shape` — shape-based P2P** (`kind=torrent`, a ToS marker, not a threat). The original P2P
      axis only knows fixed ports such as 6881-6889; of 162 origin-days with ≥300 high-port targets hit
      1-2 times, it marked only 49%. Criterion: ≥`P2P_SHAPE_MIN_PEERS`(300) targets on ports
      ≥`P2P_SHAPE_MIN_PORT`(10000) hit 1-2 times, **and** ≥`P2P_SHAPE_MIN_PORTS`(100) distinct ports.
      The port-diversity condition excludes app traffic where one service port reaches many IPs (one
      observed case: 600+ IPs but only 6 distinct ports).
    - **`apply_cross_node()` — same target from several nodes** (runs after `apply_cross_day`). When one
      public IP is port-scanned (`vert` / `portseq`) by origins on ≥2 different nodes, the findings are
      annotated and any still at SUSPICIOUS are raised to MALICIOUS. All three observed instances turned
      out to be a single account coordinating several machines. Linking is done within one log type
      (warning or info), not across the two.

    **Traffic confirmed as "not a problem" during calibration (do not add rules for it)**: 5222 is
    Telegram + WhatsApp on bare IPs, 5223 Apple push + KakaoTalk, 5228 Google push, 3478 STUN, 9339 a
    mobile game, 7680 Windows update P2P, 22067 Syncthing, 7844 cloudflared — each shows up on a dozen
    or more nodes at once. "Probing 80 and 443 on the same IP" exists on only 6 origins fleet-wide, all
    one account's ticketing tool testing CDN edges. Domains that keep failing for days are almost all
    broken monitoring agents retrying (komari / status / pulse panels) at under 1/s; no C2-beacon shape
    was found. In 31 days there was no traffic to private ranges and no single-IP flood at ≥2/s.

    None of the four axes takes part in cross-day novelty/streak.

## 6. Cross-day correlation (the core, `apply_cross_day`)

Findings are grouped by the signature `(node, origin, axis, port/target)` and processed
**day by day along a global timeline**, maintaining `prior_pool` (the union of targets from all previous
days) and a "consecutive suspicious" counter `streak`:

- `novelty` = the fraction of today's targets not in `prior_pool` (share of new faces).
- **`prior_pool` non-empty and `novelty` ≤ NOVELTY_STABLE (0.5)** → judged **WATCH** (stable recurrence =
  automation), `streak` reset to zero.
- Otherwise → stays **SUSPICIOUS**, `streak += 1`; once **`streak ≥ ESCALATE_STREAK_DAYS (3)`** →
  escalate to **MALICIOUS** (sustained scanning with rotating targets).
- Days whose single-day counts already reached the malicious line: stay MALICIOUS.
- **Missing data / CLEAN / WATCH days all break the streak** (reset to zero).
- **Retroactive de-escalation**: for signatures that were never escalated, span ≥2 days, and where a
  suspicious day's targets are a subset of other days' targets (novelty ≤ 0.5), that suspicious day is
  demoted to WATCH — so **the first day of appearance is not penalized** for having no history to
  compare against.

**Directionality**: de-escalation only goes downward (SUSPICIOUS → WATCH); escalation only comes from a
consecutive streak (SUSPICIOUS → MALICIOUS). Cross-day correlation **never** overrides a MALICIOUS
verdict produced by single-day counts.

## 7. False-positive-avoidance design (why it judges this way)

1. **Scan-type judgments do not count domains** → immunity for REALITY/SNI borrowing. The horizontal,
   vertical, and P2P axes only ever look at bare IPv4; domain destinations never enter their counts.
   No matter which big-brand SNI REALITY borrows or how much traffic it carries, it structurally
   cannot trigger a scan verdict — the immunity comes from the shape of the algorithm, not from a
   whitelist holding it back.
   - None of the three exceptions weakens this: `openai_auth` (§5.4) and `mining` (§5.9) fire only on
     **explicitly enumerated** domain lists, and borrowed SNI domains are not on them;
     `domain_storm` (§5.6) does apply to any domain, but it judges *sustained rate*, not *which
     domain was visited* — REALITY's heartbeat is low-frequency, averages well under 1 hit/sec across
     the day, and never reaches the 150-hit floor. In other words: **the act of REALITY borrowing an
     SNI produces no signal on any axis.**
2. **Fleet-shared suppression**: if the same `(destination IP, port)` appears on
   `≥ FLEET_SHARED_MIN_SERVERS (5)` nodes → treated as a mass-deployed shared application
   (Telegram/Steam/STUN/monitoring probes/mainland ISP probe pools, etc.), listed at the end of
   FLEET_SUMMARY and excluded from threat judgment. **High-risk ports are exempt from this
   suppression as a rule** (attackers converging on the same target is not a free pass), except for
   `SHAREABLE_HIGH_RISK_PORTS` (§5.1), which have legitimate multi-customer shared uses.

   > **v1.2.0 fixed a doc-vs-implementation mismatch here**: the claim that shared destinations are
   > "excluded from threat judgment" was **never actually implemented** for the IP variant —
   > `fleet_shared` was computed and then only handed to report rendering for labelling; it never
   > reached `analyze_origin` (the domain variant, `fleet_shared_domains`, *was* wired in). It is now
   > wired in.
   >
   > This fix was forced by real data: port 7001 produced 20 findings across 20 unrelated customers,
   > all targeting the same set of cloud IPs with heavy overlap between customers — an application or
   > proxy backend. One of those destinations appeared on 6 distinct nodes, already past
   > `FLEET_SHARED_MIN_SERVERS`, yet was shielded by the "high-risk ports are exempt" rule. Wiring in
   > the suppression cut 20 findings to 6; the remainder were the same phenomenon below the 5-node
   > threshold, so 7001's threshold was then raised above the observed benign ceiling (15 hosts) to
   > `(20,40)`, following the same approach already used for port 22. That port's precision on this
   > dataset was 0/20.
   The domain variant works the same way: a domain appearing on `≥ FLEET_SHARED_DOMAIN_MIN_SERVERS (15)`
   nodes → treated as fleet-wide common infrastructure (CDN/ads/big-brand domains, etc.) and removed
   from the statistics of the "domain scatter" axis (noise reduction for that one axis only; no other
   judgment is affected). Calibrated on full data from 87 nodes: the median node-coverage count for a
   domain is just 1, p95 = 4, so 15 is already far above the noise line — spot-checking around that
   threshold shows nothing but CDNs, ad SDKs, and big-brand domains.
3. **The vertical axis excludes common service ports**, avoiding false positives from multi-port CDN access.
4. **Novelty stability judgment**: target reuse = automation = WATCH; only continuously "rotating to new
   targets" escalates.
5. **Retroactive de-escalation on first appearance**: during batch processing, data from other days is
   used to re-judge a stable signature's first day as WATCH.

## 8. Stateless & single-day usability

- The engine is **stateless**: no database, no reading of the previous `result/`; every run recomputes
  from the raw files currently on disk.
- **It works with a single day**: only the cross-day machinery depends on history, in two places —
  (1) cross-day de-escalation/escalation for `horiz`/`vert`, and (2) the `openai_auth` cross-day
  real-usage verification. With just one day neither has evidence to work with: stable automation
  cannot be proven, and genuine product usage on other days cannot be looked up → both conservatively
  stay at SUSPICIOUS (**over-report rather than under-report**), and the escalation path (which needs
  ≥3 consecutive days) does not trigger either. This is graceful degradation; every single-day axis
  still works normally.

## 9. Tunable parameters (all at the top of each file)

| Parameter | Meaning |
|---|---|
| `HIGH_RISK_PORTS` / `TELNET_PORTS` | High-risk port sets |
| `SHAREABLE_HIGH_RISK_PORTS` | High-risk ports with legitimate multi-customer shared uses, which therefore **do** participate in fleet-shared suppression |
| `PORT_THRESHOLDS` / `DEFAULT_THRESHOLDS` | Horizontal axis (suspicious, malicious) distinct-IP thresholds |
| `N_LOW_PORTS_SUSPICIOUS/MALICIOUS` | Vertical axis low-port count thresholds |
| `COMMON_SERVICE_PORTS` | Common service ports excluded from the vertical axis |
| `TORRENT_PORTS` / `TORRENT_MIN_DISTINCT` | P2P detection |
| `FLEET_SHARED_MIN_SERVERS` | Node-count threshold for shared applications |
| `NOVELTY_STABLE` | ≤ this value counts as "stable recurrence" → demote to WATCH (default 0.5) |
| `ESCALATE_STREAK_DAYS` | Consecutive suspicious days needed to escalate to MALICIOUS (default 3) |
| `OPENAI_AUTH_DOMAINS` / `OPENAI_USAGE_DOMAINS` | OpenAI auth domain / product domain allowlists |
| `OPENAI_AUTH_MIN_HITS` / `OPENAI_USAGE_MAX_RATIO` | Hit-count threshold / product-share ceiling for the auth-abuse rule |
| `OPENAI_CROSSDAY_USAGE_MIN` | Cross-day real-usage verification threshold: product-domain hits ≥ this on any other day demotes to WATCH (default 50) |
| `DOMAIN_STORM_MIN_HITS` / `_MIN_RATE` / `_MIN_SPAN_SEC` | Single-domain connection storm: hit floor 150 / sustained rate floor 2.0 per second / span floor 20 seconds |
| `DOMAIN_SCATTER_MIN_DISTINCT` / `DOMAIN_SCATTER_MAX_TOP_SHARE` | Distinct-domain-count threshold / max single-domain share for the domain-scatter rule |
| `MULTIPORT_PORT_MIN_IPS` / `_MIN_PORTS` / `_SUSPICIOUS` / `_MALICIOUS` | Multi-port horizontal scan: min IPs for a port to count as reused / reused ports per target IP / suspicious and malicious host-count thresholds |
| `MULTIPORT_MAX_HITS` / `_MAX_RUN` / `_MIN_HIGHRISK` | The multi-port axis's three noise filters: sustained-relationship ceiling / contiguous-port-block ceiling / minimum high-risk ports for the semantic anchor |
| `MINING_DOMAIN_HINTS` | Mining pool domain signature substrings |
| `MINING_STRATUM_PORTS` / `MINING_SESSION_MIN_HITS` | Stratum port set / sustained-session hit threshold used to separate "actually mining" from "just browsed a pool's website" |
| `MAIL_PORTS` / `MAIL_SPRAY_SUSPICIOUS` / `_MALICIOUS` | Mail-port spraying: port set / suspicious and malicious /16 thresholds (40 / 150) |
| `NETSAMPLE_*` / `SWEEP_MIN_HOSTS` / `LAN_DISCOVERY_PORTS` / `SCAN_LOWHIT_*` | Range sampling, /24 sweeps and their shared low-hit test |
| `PORTSEQ_MIN_RUN` / `_MALICIOUS_RUN` / `_LOWHIT_SHARE` | Sequential single-target scans: consecutive-port thresholds (200 / 1000) and low-hit share |
| `PROXYWARE_CLIENT_ENDPOINTS` / `PROXYWARE_BRAND_HINTS` | Bandwidth-resale client endpoints (MALICIOUS on hit) / brand sites (INFO) |
| `SENTINEL_RPC_DOMAINS` / `SENTINEL_RPC_IP_ENDPOINTS` / `SENTINEL_RELATED_SUFFIXES` | Sentinel dVPN node RPCs and related domains |
| `P2P_SHAPE_MIN_PORT` / `_MIN_PEERS` / `_MIN_PORTS` | Shape-based P2P |
| `FLOOD_*` / `ATTACK_METER_MIN_HITS` | CC-flood escalation / traffic-counter sites |
| `HORIZ_HEAVY_TARGET_PORTS` | Horizontal axis drops targets hit on very many ports that day |
| `OPENAI_CROSSDAY_WINDOW_DAYS` / `OPENAI_SENTINEL_DOMAINS` | Window for the cross-day usage check / anti-bot endpoint counted on the login side |

## 10. Running it

```
python classify_logs.py        # run first, so info can cross-reference it
python classify_info_logs.py
```
Both write a per-node report for each date plus a fleet-wide cross-day summary. Reports and summaries
are sectioned as `MALICIOUS / SUSPICIOUS / WATCH / INFO` (INFO gets its own section and is never mixed
into WATCH). Every flagged entry carries two explanation lines: **trigger** (which rule matched, at
what scale, against what threshold) and **rating** (why this severity / what the cross-day judgment
was) — the reasoning is always reconstructable from the output alone.

## 11. Known boundaries / design trade-offs

- `origin` is an internal IP; the same origin IP on different nodes **does not mean the same device** —
  statistics use "node-IP" as the unique unit.
- Thresholds are calibrated against 24h snapshots (an earlier version merged a full month of data; the
  reason strings have been reworded to per-day phrasing).
- IP attribution analysis (ipinfo.io) was done **manually and offline**; it is **not in the scripts**
  (keeping them purely offline and reproducible).
- Escalation requires ≥3 **consecutive calendar days** that all have data and are all judged suspicious;
  **intermittent suspicion (with clean days or missing data in between) does not escalate**. This is
  deliberate ("consecutive" semantics).
- On the point that "persistence itself can also be a threat": currently only "persistent + rotating
  targets" escalates; "persistent + fixed targets" is judged WATCH.
- The single-domain connection storm axis depends on the upstream timestamp field, which only exists
  from 2026-07-29 onward. **Older dates carry no such field, so the axis is silently inert on those
  days** — that is missing input, not a missed detection.
- **This engine was calibrated on a fleet whose business is predominantly proxy / VPN traffic.**
  Several noise-reduction rules (`SHAREABLE_HIGH_RISK_PORTS`, the multi-port axis's four filters,
  7001's special threshold) target benign shapes specific to that environment — proxy pools,
  subscription node lists, port-mapping gateways, CDN alternate ports. In a different environment
  (a pure corporate intranet, say) these rules will be over-conservative and can be relaxed.
  Conversely, any newly added high-risk port must first be checked for collisions with the port
  ranges that environment's ordinary business uses.
- **The `openai_auth` axis produced zero findings across the most recent 25 days, so its code path has
  not been exercised in practice.** The threshold was lowered from 300 to 150 (300 was above the
  observed population maximum of 251, which had silently disabled the axis), but whether it fires
  correctly after that change has not been confirmed against a real sample.
- Output not yet reviewed entry by entry: both engines' SUSPICIOUS lists, and the `domain_scatter`
  and `torrent` entries.

## 12. Changelog

### v1.3.0

Based on a manual read of 31 days of archives, 2026-11-01 to 12-01 (21,236 warning / 37,427 info
origin-days), cross-checked against on-disk forensics of some machines. Criteria and calibration for each
axis are in §5.10; this section lists only what changed.

**New detection**

- `mail_spray` (mail-port spraying): mailbox credential stuffing was invisible before (one case reached
  4577 hosts on port 993 across 2778 /16s in a day, nine days running; the old engine gave only a
  "domain scatter" INFO).
- `netsample` / `cdn_probe` (range sampling, one IP per /24); sampling of Cloudflare ranges is INFO.
- `subnet_sweep` (whole-/24 sweeps on common ports).
- `portseq` (sequential single-target port scans, not limited to ports ≤1024; high-port sequential scans
  were previously all judged clean).
- `proxyware` (bandwidth-resale / proxy-exit software): judged by **client endpoint**, not brand name, and
  MALICIOUS on any hit (operator's rule). The list covers traffmonetizer, packetstream, earn.fm, Mysterium,
  EarnApp (including its installer CDN), the Bright Data SDK, the DataImpulse seller client, Wipter, 9Hits,
  and **Sentinel dVPN nodes** (the RPC endpoints from the node config, plus related domains). Scan findings
  on the same day are annotated as possibly relayed traffic.
- `p2p_shape` (shape-based P2P: many one-off peers on random high ports), catching roughly the half that
  the fixed-port method missed.
- `attack_meter` (dstat-style traffic counters), plus CC-flood escalation for `domain_storm` (several bare
  IPs on web ports hammered inside the storm window, info engine only; or a counter site visited that day).
- `apply_cross_node()`: when one public IP is port-scanned by origins on ≥2 nodes, findings are annotated
  and SUSPICIOUS is raised to MALICIOUS.

**Fixes**

- `domain_storm` recalibrated (rate 2.0 → 0.9, hits 150 → 1000): upstream drops repeat hits from one origin
  to one destination within one second, so counts are capped near 1/s and the old threshold had switched the
  axis off. **Concurrency is therefore invisible in the logs**; any reasoning based on it is void.
- Two target filters on the horizontal high-risk axis: big-provider **service** ranges are dropped (no
  cloud-hosting ranges), and targets hit on ≥100 ports that day are dropped. Fixes 445 "to" Google/Cloudflare,
  git over SSH counted as an "SSH fan-out", and port-hopping peers landing on 37215 by chance.
- Port 22 may be downgraded from MALICIOUS to WATCH by cross-day stability (info engine only). This is the
  only exception to §6's "cross-day never changes a single-day MALICIOUS": a fixed SSH inventory that grows
  slowly crosses the malicious line although its targets are almost all old ones.
- `openai_auth`: the cross-day real-usage check now looks only at ±`OPENAI_CROSSDAY_WINDOW_DAYS`(3) days
  instead of any day in the archive (usage early in the month used to downgrade many later days of pure
  registration-bot traffic); OpenAI's anti-bot endpoint `sentinel.openai.com` counts on the login side
  (heavy normal users barely touch it).
- The `proxyware` reason no longer asserts "installed on this machine": for a machine that itself serves as
  someone's proxy (an airport backend, an open SOCKS/HTTP proxy — including weak-password ones found by
  scanners), a downstream user running a client looks identical. Either way the exit is the fleet's IP and
  the handling is the same, so the engine marks it MALICIOUS.
- Added and then removed because they killed too many innocents: Grass / Gradient (browser extensions) and
  the Keplr wallet's Sentinel endpoints (polled automatically once the wallet is installed). Comments in the
  code say not to add them back.

**Reports**

- The cross-day overview `FLEET_SUMMARY_*.txt` now opens with a per-machine merge: one line per machine
  (severity, number of days, first and last date, triggers); the per-day lists remain below. A machine hit
  every day of the month no longer buries the other alerts.

**Effect** (same 31 days, old → new): warning MALICIOUS 10→79, SUSPICIOUS 2→3, WATCH 2→2, INFO 53→57, P2P 83→98;
info MALICIOUS 17→462, SUSPICIOUS 25→30, WATCH 62→61, INFO 370→337, P2P 383→513 (units are machine-days).
Merged per machine, info-side MALICIOUS is 47 machines. Nearly all of the growth comes from `proxyware`: a
group of Sentinel dVPN nodes and EarnApp exits hit almost every day of the month, and a shared gateway hit
all month via the Bright Data SDK; the rest is mainly `mail_spray` and the new scan axes. Existing verdicts
were lowered only by the horizontal-axis target filters and the port-22 cross-day downgrade; windowing
`openai_auth` moved a 4-day stretch of registration-bot traffic from WATCH back to SUSPICIOUS.

**Known limitations**

- **Collection blind spot**: connection logs cover only nodes whose egress goes through mihomo and is reported
  by the incus agent. PVE and KVM nodes, and incus nodes whose egress unit is not named `mihomo-*`, have no
  logs; the longest-running bandwidth-resale machines found were all in the blind spot. "Not in the logs" does
  not mean "no activity". Node names come from the host's service name and can differ from the instance table.
- **Fields dropped upstream**: report lines carry no protocol (TCP and UDP are mixed, so SIP scanning and
  reflection cannot be judged), single hits have no timestamp, and there are no byte counts or durations
  (long-lived mining, implants calling home and slow brute force are invisible). The data exists upstream.
- **Attribution**: logs only carry node + internal IP, and internal IPs are reassigned after an instance is
  deleted; when mapping to accounts with the current instance table, always check the creation date.
- **Seen but not turned into rules**: sprays on 8080 and similar ports validating public proxy lists (too
  ambiguous); steady reconnects to one target (indistinguishable from latency monitoring); the "proxy exit"
  shape (switching on and off, thousands of rare destinations a day; hard to tell from multi-user proxy pools,
  too few positives).
- **Rules with few samples**: `attack_meter`, CC-flood escalation and `apply_cross_node()` each rest on 1-3
  observed cases; their thresholds cannot be calibrated further.

**New tunables**: `MAIL_PORTS`, `MAIL_SPRAY_*`, `NETSAMPLE_*`, `SCAN_LOWHIT_*`, `SWEEP_MIN_HOSTS`,
`LAN_DISCOVERY_PORTS`, `PORTSEQ_*`, `PROXYWARE_CLIENT_ENDPOINTS`, `PROXYWARE_BRAND_HINTS`, `SENTINEL_RPC_*`,
`SENTINEL_RELATED_SUFFIXES`, `SENTINEL_NODE_MIN_HITS`, `P2P_SHAPE_*`, `FLOOD_*`, `ATTACK_METER_MIN_HITS`,
`HORIZ_HEAVY_TARGET_PORTS`, `OPENAI_CROSSDAY_WINDOW_DAYS`, `OPENAI_SENTINEL_DOMAINS`.

### v1.2.0

This release came out of a **manual, log-by-log review** of 25 days of full data (reading the raw
logs and comparing them line by line against the engine's output). It fixes three sources of false
positives and two structural blind spots.

**Missed-detection fixes**

- **New `multiport` axis (multi-port horizontal scan, port-agnostic).** Previously the horizontal axis
  only looked at the high-risk port allowlist and the vertical axis only at ports ≤1024, so neither
  covered the most common scanner behaviour of all — sweeping an entire netblock with a custom port
  list. In testing, an origin was re-scanning whole hosting netblocks on
  2375/2376/5601/6697/7001/8118 every 40–60 minutes, and the old engine rated the entire node
  "0 malicious / 0 suspicious / 12 clean". See §5.8 for the four accompanying noise filters.
- **`HIGH_RISK_PORTS` expanded**: added 2375/2376 (Docker), 4444 (Metasploit), 5601 (Kibana),
  7001 (WebLogic), 9200 (Elasticsearch), 11211 (memcached), 2181 (ZooKeeper), 5984 (CouchDB),
  623 (IPMI), 6667/6697 (IRC), 5432 (PostgreSQL). **Deliberately excludes 27017** (collides with
  Steam's game server port range — see §5.1).
- **New `mining` / `mining_web` axes**: mining pool domains were previously invisible entirely,
  because domains are immune to every other axis.
- **`OPENAI_AUTH_MIN_HITS` lowered from 300 to 150**: the observed population maximum for daily auth
  hits was only 251, so a threshold of 300 sat above the entire population and had silently disabled
  the axis (0 findings in 25 days). The real discriminator is the product-usage share (≤5%); the hit
  count only filters out small samples.

**False-positive fixes**

- **`domain_concurrency` overturned and rewritten as `domain_storm`** (§5.6). The old axis alone
  produced 2166 findings — 87% of all findings — hitting Google / Cloudflare / Apple / Netflix /
  Microsoft telemetry. Root cause: `count ÷ distinct_secs` measures how many connections a client
  opens per event (a browser's 6+1 per-host pool makes the ratio exactly 7), not burstiness, and is
  insensitive to time span. After switching to sustained rate, findings dropped to 2 (warning) and
  3 (info).
- **Four noise filters on the new `multiport` axis** (§5.8): proxy pools, subscription node lists,
  port-mapping gateways, and Cloudflare alternate ports all match the raw shape. The requirement that
  the semantic anchor be evaluated **per target host** is especially important.
- **`mining` axis tiering** (§5.9): the first version rated "browsing a mining pool's website" as
  SUSPICIOUS; all 23 findings were single-digit-hit visits to pool marketing sites on port 443. Now
  split into `mining` (SUSPICIOUS) and `mining_web` (INFO).

**Structural fixes**

- **`fleet_shared` is now actually passed to `analyze_origin`**: the IP-side fleet-shared suppression
  that §7.2 has always described was **never implemented** — the set was only used for report
  labelling and never entered the judgment logic (the domain-side variant *was* wired in).
- **New `SHAREABLE_HIGH_RISK_PORTS`**: separates high-risk ports that ordinary business would never
  dial (telnet/RDP/SMB/Docker — exempt from shared suppression) from those with legitimate
  multi-customer shared uses (app panels / managed databases / IRC / proxy backends — subject to it).
- **`PORT_THRESHOLDS[7001] = (20,40)`**: this port has a large legitimate shared-use population on
  this fleet; measured precision was 0/20 with a benign ceiling of 15 hosts, so the threshold was
  raised above that ceiling following the approach already used for port 22.
- **xref now gets fleet context**: `load_warning_status` previously called `analyze_origin(o)` bare,
  with no fleet parameters at all, effectively disabling shared suppression and making xref more
  sensitive than an actual warning run. It now builds an index from that day's full warning set.

**New tunable parameters**: `SHAREABLE_HIGH_RISK_PORTS`, `MULTIPORT_*` (7), `DOMAIN_STORM_*` (3),
`MINING_DOMAIN_HINTS`, `MINING_STRATUM_PORTS`, `MINING_SESSION_MIN_HITS`.
**Removed**: `DOMAIN_CONCURRENCY_MIN_HITS`, `DOMAIN_CONCURRENCY_RATIO_MIN`.

### v1.1.0

- **New INFO severity tier** (`CLEAN < INFO < WATCH < SUSPICIOUS < MALICIOUS`). Exploratory /
  informational verdicts land here and get their own section in both the per-node reports and
  FLEET_SUMMARY, instead of being mixed into WATCH (which means "verified across days and demoted").
- **`domain_scatter` (domains too scattered) moved from WATCH to INFO.** Detection logic and
  thresholds are unchanged; only the tier it reports at changed.
- **New `domain_concurrency` axis**: uses `count ÷ distinct_secs` to detect hits crammed into the same
  second, rated SUSPICIOUS. Calibrated on 29635 real samples (observed ratio never exceeded 1.833;
  REALITY's heartbeat sits at exactly 1.0). It is the only axis that acts on any domain rather than a
  fixed enumerated list (`openai_auth` counts domains too, but only its two allowlists).
- **`openai_auth` gains cross-day real-usage verification**: ≥ `OPENAI_CROSSDAY_USAGE_MIN` (50)
  product-domain hits on any other date demotes the finding to WATCH, naming the day and hit count.
  This fixed a real false positive (a heavy user who happened to only refresh a token one day). The
  single-day 300 / 5% thresholds are unchanged.
- **Parser accepts the optional timestamp suffix on destination lines**
  (`[t first~last avg=… secs=…]`, produced upstream from 2026-07-29), stored on
  `Dest.first_s / last_s / avg_sec / distinct_secs`. Old-format lines still parse as before.
- **`openai_auth` reason text now includes a timing description** (first/last hit, span, mean
  interval) for human review only — it feeds no threshold.
- New tunable parameters: `OPENAI_CROSSDAY_USAGE_MIN`, `DOMAIN_CONCURRENCY_MIN_HITS`,
  `DOMAIN_CONCURRENCY_RATIO_MIN`.

### v1.0.0

First standalone release after SentinelX was split into Misaka (closed source) and Kuroko (this
repository, open source); version numbering restarts here.

## 13. License

**SentinelX Kuroko** is released under the
[Creative Commons Attribution-NonCommercial 4.0 International License (CC BY-NC 4.0)](LICENSE).

You are free to **use, modify, and redistribute** this code, provided that:

- **Attribution** — you give appropriate credit to **Uzumaru** and the **SentinelX Kuroko** project,
  include a link to the license, and indicate whether you made changes.
- **NonCommercial** — you may **not** use it for commercial purposes, including selling it,
  selling a service built on it, or bundling it into a paid product.

This license covers **this repository only**. **SentinelX Misaka and the complete SentinelX system
remain closed source** and are not licensed under CC BY-NC 4.0.

Copyright © 2026 Uzumaru.
