# Host operator workflow

Tracegate production is managed through systemd on native hosts, the local
engine artifact store, and private role overlays. Engine units never pull at
start: each starts the image recorded by immutable digest in
`/var/lib/tracegate/artifacts`.

1. Build and validate the public release with `make release-check` and
   `scripts/build_release_artifacts.sh VERSION`.
2. Record the selected application image tags and the promoted engine digests
   in the private repository. `deploy/host/artifacts.json` defines which
   components exist and which upstream channel each follows.
3. Render/decrypt the reviewed private inventory into root-only files outside
   both repositories.
4. Verify checksums, install the host-runtime archive into a new release
   directory, then run `tracegate-host-deploy preflight`. Preflight prints
   `tracegate-artifacts status` for the role when a store already exists.
5. Run `tracegate-host-deploy deploy`. Before changing any state it captures
   the digests of the currently running engines (`tracegate-artifacts
   capture`) and aborts unless the store verifies for every role unit; it then
   requires a successful backup, applies migrations, replaces containers and
   waits for database-backed API readiness.
6. Validate role services and sustained client payload before proceeding to
   the next host.
7. To change an engine version: `tracegate-artifacts stage <component>`,
   probe the staged image, `tracegate-artifacts promote <component> <digest>`,
   restart one affected unit, probe, then continue; `tracegate-artifacts
   rollback <component>` restores the last-good digest. Routine upstream
   updates are handled by the engine update supervisor (see "Engine
   updates" below).
8. On failure, use `tracegate-host-deploy rollback`; retain the failed logs,
   backup and release directory for review. The artifact store is never
   removed or retagged by a rollback.

Environment-specific inventory, DNS, firewall inputs, certificates, rendered
profiles, decoy content and credentials belong exclusively to
`tracegate-private` and production storage.

## Optional port features

These settings apply to new issuance and to re-issues; stored revisions keep
working as issued. Changing them changes the rendered firewall and listeners
on the next deploy or bundle reapply; that apply is a separate approved step,
never part of editing the environment.

- **Direct Reality port.** `REALITY_DIRECT_PORT` is the TCP port written into
  new and re-issued Direct VLESS/REALITY revisions. Endpoint keeps serving
  every port that issued revisions use.
- **Telegram Proxy routes.** The mobile choice uses the existing Entry tunnel.
  To enable the home choice, set `MTPROTO_HOME_HOST` to a name or address
  reachable at Endpoint, `MTPROTO_HOME_LISTEN_IP` to its local IPv4 bind
  address, and `MTPROTO_HOME_PORT` to an unused, unprivileged TCP port.
  Set them in both the Endpoint runtime and private bundle-render environments.
  The home Telemt instance shares the mobile route's FakeTLS SNI, cover target
  and account grants. Its listener advertises `MTPROTO_HOME_MSS` (default 256).
  The generated Endpoint firewall rule accepts only the configured destination
  address and port.
  After the approved Endpoint deploy and bundle reapply, check the home unit
  and test both authenticated routes with Telegram media transfers. Capture the
  home SYN-ACK and ClientHello to verify segmentation. Repeat these route
  checks when promoting a Telemt image.
- **Hysteria2 port hopping.** On by default: when the Endpoint runtime
  environment has no `HYSTERIA_GECKO_HOP_PORTS` / `HYSTERIA_SALAMANDER_HOP_PORTS`
  keys, `tracegate-host-deploy` generates a random private 3000-port range for
  each and appends it before restarting services. Set a key to an empty value
  to disable hopping for that listener, or to `LO-HI` (within 1024-65535, at most 30000
  ports, not overlapping each other or another UDP listener on the host), plus optionally
  `HYSTERIA_HOP_MIN_INTERVAL_S` (default 20, at least 5) and
  `HYSTERIA_HOP_MAX_INTERVAL_S` (default 60, greater than the minimum). Set
  them in the environment of the API (issuance) and of the bundle renderer.
  The renderer appends a `tracegate_hysteria_hop` nat table to the Endpoint
  `nftables.conf` after private overlays; when the Salamander listener binds
  a different address than Gecko, set `HYSTERIA_SALAMANDER_LISTEN_HOST_TRANSIT`.
  The Endpoint deploy also loads that table on the live host with
  `tracegate-hysteria-hop-apply` once the release is healthy: it checks the
  table with `nft -c`, replaces only `table inet tracegate_hysteria_hop`, and
  adds an include to the host's `nftables.conf` (checked, reverted on
  failure) so it survives a reboot. Run it by hand after changing a range.
  New and re-issued Direct revisions carry the range; existing revisions do
  not. Check on the host that nothing else listens on UDP inside the ranges.

## Retired client families

VLESS WebSocket-TLS and VLESS gRPC-TLS (the former "Backup" profiles and the
legacy WebSocket/gRPC Chain variants) were retired in 4.1.1:

- the deploy migration revokes every remaining connection and revision of
  both protocols; the rows still load and display, and nothing of them can be
  issued, re-issued, activated or exported again;
- the agent no longer adds client users of these protocols to any Xray
  inbound, even when its local artifact index still holds them;
- the public templates no longer proxy WebSocket or gRPC client traffic. The
  Endpoint `/ws` path and its Xray inbound remain only as the carrier of the
  `entry-local-endpoint-egress` Telegram Proxy mode; the Entry Xray template
  kept its unreachable, client-less WebSocket and gRPC inbounds until 4.1.2,
  which removed them;
- hand-managed host configuration and private profiles that still list the
  retired surfaces or profile names keep passing preflight, with a warning
  where the names appear in a desired-state file. A private bot guide file
  that still mentions the Backup profiles has to be edited by hand.

Entry Hysteria (Chain Hysteria: Hysteria2 in Chain mode on the Entry UDP/443
listener) was retired in 4.1.2. Chain is issued only as VLESS Reality:

- the deploy migration revokes every remaining Hysteria2 Chain connection and
  revision; Direct Hysteria is untouched. The API refuses new Chain Hysteria
  connections, and nothing of them can be re-issued, activated, pushed or
  exported again;
- the Entry host deploy stops and disables `tracegate-hysteria@entry.service`
  before it restarts the role (an absent unit is fine) and no longer lists it
  among the Entry units; a rollback to an older release that still ran it
  starts it again. The `tracegate-hysteria@.service` template stays for
  Endpoint;
- the Entry agent no longer renders, reloads or reports Hysteria: its health
  expects only TCP/443, Xray and HAProxy, its runtime contract drops the
  Hysteria component and the Chain Hysteria client cap, and it strips an
  Xray-native Hysteria inbound from a hand-managed base config. The Entry
  engine updater tracks no Hysteria engine;
- the Entry firewall template no longer accepts public UDP/443; a
  base-bundle reapply replays it on Entry. A hand-managed Entry firewall (for
  example the origin ruleset loaded by `tracegate-entry-firewall.service`)
  and a stale `hysteria/server.yaml` under the Entry agent base directory are
  not changed by the deploy; close UDP/443 there and remove that file by hand
  when convenient;
- the Entry Xray template drops its retired client-less WebSocket and gRPC
  inbounds. The Entry-to-Endpoint bridge, the Telegram Proxy route and the
  host-wide Entry traffic cap are unchanged;
- the `HYSTERIA_CHAIN_CLIENT_*` and `*_ENTRY` Hysteria settings are still
  accepted in env files but no longer drive any runtime behaviour.

## Reading alerts: failed, no data, query error

Every Grafana alert rule reports one of three distinct states:

- **Failed** — a probe or check ran and its result crossed the rule's
  threshold. Only failed alerts page the operator as critical.
- **No data** — the signal is missing: the probe never ran, the scrape is
  gone, or the metric is absent. No-data alerts are warnings and never page
  as critical; they mean monitoring cannot see the signal, not that the
  service failed. The dedicated warning rule "NO DATA: backhaul egress probe
  metrics missing" names the backhaul channel whose probe metrics are absent.
- **Query error** — Grafana could not evaluate the rule's query at all. Also
  a warning and never a confirmed failure.

Alert rules changed in this repository take effect in Grafana only after the
operator re-runs the Grafana bootstrap on the host; that re-run is a separate
approved step and is not part of a normal deploy.

## Engine updates

`tracegate-engine-update` (daily `tracegate-engine-update.timer`, one
`run` per host) keeps engine images current without ever trading away
working client connections. It is per host: each host decides only for the
engine units of its own role (`TRACEGATE_HOST_ROLE`).

How a new image moves through it:

1. **Discover** (no pull). For every component with an `update` block in
   `deploy/host/artifacts.json` it asks the upstream registry anonymously
   for the digest of the tracked tag. `{"track": "channel"}` follows the
   channel tag (for example `latest`); `{"track": "semver", "allow": "v2.*"}`
   follows the highest stable `MAJOR.MINOR.PATCH` tag inside that major and
   never crosses it. Multi-platform tags are recorded by their index digest
   (what `docker pull` reports in RepoDigests) and must contain linux/amd64.
2. **Soak.** A digest becomes eligible after it has stayed the newest one
   for `TRACEGATE_ENGINE_UPDATE_SOAK_DAYS` (default 3) since it was first
   seen. A digest that is replaced or withdrawn upstream is dropped and the
   soak starts again for its successor. A failed discovery run does not
   reset the soak.
3. **Stage** by digest through the artifact store (`stage` stays the only
   pull) and verify the pulled image reports that digest.
4. **Static check** with the candidate image against the live runtime
   config, read-only and without network: `xray run -test` for every Xray
   config the host's units mount, `promtool check config` for Prometheus.
   Other engines record "no static check". A failing check rejects the
   digest; a check that cannot run (missing config, docker error) is retried
   on the next run.
5. **Activate or queue.** Automatic activation needs all of: policy `auto`
   for this role, no hold, the soak passed, the static check passed and a
   complete authenticated probe set for the component on this role.
   Otherwise the candidate becomes `pending-approval` and the owner is
   notified. At most one component is activated per run.

Activation first runs the probe set against the current image (baseline;
a failing baseline queues the candidate and changes nothing), re-checks the
hold, promotes the digest, then restarts the component's units on this host
one at a time and runs the probe set after each restart. Any failure rolls
back to the previous digest (last-good is restored as it was), restarts the
units again, re-probes, rejects the candidate with its evidence and stops.
If the probes still fail after the rollback, the supervisor also turns the
hold on.

Probe sets (every sample of a window of at least 10 seconds must pass):

- every component: units active, running containers use the expected
  digest, agent health `overall_ok`;
- Endpoint Xray: a synthetic VLESS+REALITY client (the candidate image)
  using the internal Entry backhaul identity through the local Reality
  listener fetches a 204 endpoint repeatedly, and every backhaul channel in
  Prometheus reports success with a probe newer than the switch;
- Endpoint Hysteria uses the candidate image to fetch a complete 512 KiB
  HTTPS response through each local listener at every sample. With no
  backhaul token, the updater uses a two-minute service login signed with
  the agent authentication key. This requires an updated agent, a key
  of at least 32 characters and local routing via loopback for both
  listener and peer. A configured backhaul token still takes precedence.
  Synthetic client configs pass through private named pipes.
- ShadowTLS and Entry Xray require fresh success from every backhaul channel (Endpoint from
  Prometheus, Entry from its agent `/metrics`);
- Prometheus: `/-/ready`; Grafana: `/api/health` with database `ok`;
- Endpoint Telemt requires both configured routes, matching issued grants
  and service identity, and a paired restart dependency. Both containers
  must run the expected digest, report healthy and complete fresh upstream
  RPC handshakes. Each sample authenticates both FakeTLS responses with
  the bootstrap identity. Missing coverage queues the update for review.
  Entry Xray still requires operator approval. Entry Hysteria was retired
  in 4.1.2.

Default policies (`policy` in the registry):

| Component | Endpoint | Entry |
| --- | --- | --- |
| xray | auto | notify |
| hysteria | auto | - (retired on Entry in 4.1.2) |
| shadowtls | auto | auto |
| telemt | auto (requires both routes) | notify |
| prometheus | auto | - |
| grafana | auto | - |

These probes measure that issued connections of the probed paths keep
working on this host after the switch; they do not measure censorship
resistance of a new engine release.

Set `ENTRY_CLIENT_MSS` in the private bundle-render environment when Entry
needs a per-listener TCP MSS. It applies before SNI routing and leaves the
issued client links intact. A private HAProxy overlay owns its own bind options.

Operator commands (run on the host, as root):

- `tracegate-engine-update status [--json]` shows candidates, their status
  (discovered, staged, checked, pending-approval, activated, rejected),
  soak time left, policy, the probe plan and the last evidence.
- `tracegate-engine-update approve COMPONENT DIGEST [--no-soak]` activates
  a known candidate through the same probe and rollback path, also when the
  policy is `notify` or a hold is on. `--no-soak` skips the remaining soak.
  This command refuses rejected digests.
- `tracegate-engine-update requalify-xray DIGEST` makes one audited attempt
  after an operator repairs an Xray config rejection or a Reality failure
  with verified rollback. First verify sustained authenticated traffic and
  Endpoint egress in isolation. Operator rejections remain final. The current
  digest must pass soak, hold, local image, static and full probe checks.
  A failed baseline leaves the rejection in place. A failed switch rolls back.
- `tracegate-engine-update reject COMPONENT DIGEST` marks a digest as never
  to be staged or activated.
- `tracegate-engine-update hold on|off` freezes or releases all automatic
  activation on the host (discovery, staging and checks continue).
- `tracegate-engine-update discover` only records upstream digests.

State lives next to the artifact store: `updates.json` (mode 0600; every
candidate with first/last seen, status and evidence) and the `updates.hold`
file. Every action is appended to the artifact `journal.jsonl`. A digest
that was activated and later rolled back by hand is never re-activated
automatically.

Notifications need no extra credentials on Entry: each agent exports
`tracegate_engine_update_pending`, `tracegate_engine_update_rejected`,
`tracegate_engine_update_last_rejected_timestamp_seconds`,
`tracegate_engine_update_last_run_timestamp_seconds`,
`tracegate_engine_update_last_success_timestamp_seconds` and
`tracegate_engine_update_hold` from that state, and the warning rules
"engine update awaits approval", "engine update rejected" and "engine
update supervisor not succeeding" carry `notify=owner`, which the API alert
webhook forwards to the bot even at warning severity. As with every rule,
their no-data and query-error states stay silent.
