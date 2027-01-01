# Zigbee Monitor — Live traffic and device message analysis

## Next release candidate: adaptive battery monitoring

This candidate adds stable IEEE-based battery history, interval learning, a pluggable decoder registry, configurable thresholds and battery detail panels while preserving the previous deployment and interfaces. **Read [the next-release upgrade and configuration guide](docs/NEXT_RELEASE.md)** before deploying. It supersedes earlier statements below about per-session-only telemetry for devices with a verified metadata sidecar. The LUMI `lumi.sen_ill.mgl01` proprietary voltage decoder is enabled following verification against actual packet payloads; the IKEA TRÅDFRI E1525/E1745 motion sensor and eleven additional model families use upstream-verified firmware-dependent scaling rules, with a separate firmware-independent override for the original wireless dimmer. The precise TREDANSEN cutover is 24.4.13; newer standard IKEA devices retain normal ZCL scaling. Twelve additional Xiaomi/Aqara model families now have 14 enabled upstream-verified, exact-fingerprint FF01, FF02 or FCC0/F7 rules, including high-resolution voltage preference and model-specific estimated percentages where appropriate. Live capture automatically requests lossless EK bytes when required; the included offline verifier can inspect local captures. All decoder events distinguish capture-verified, upstream-verified and experimental mappings; unsupported vendor candidates remain disabled. See the [model evidence and EK verification guide](docs/NEXT_RELEASE.md#upstream-verified-xiaomi--aqara-models) for the model list and limitations.

**Tuya / MOES / AVATTO:** The release includes 79 upstream-verified EF00 decoder definitions for 75 exact manufacturer/model fingerprints (see the [Tuya model and datapoint catalog](docs/TUYA_BATTERY_DECODERS.md)). Percentage reports, three-tier battery states and explicit low flags are kept distinct. No universal TS0601 datapoint assumption, guessed voltage mapping, active polling, or synthetic percentages from enums. Verification against this installation's captures remains outstanding.

## Storage overview, battery monitoring and device inactivity

This release adds two live, read-only dashboard panels: **Storage &
retention** and **Battery & device activity**. The API continues to use
the same capture database and separate alert database. Docker Compose
still mounts `data/` and `config/`; rebuild the existing containers and
restart the capture supervisor to enable the new schema.

### Storage overview

The Storage & retention panel automatically refreshes every 15 seconds
via `GET /api/storage`. It shows:

- PCAP/PCAPNG file count and total file lengths in the monitored capture
  directory, split into retention-managed and unmanaged files. Symlinks
  and nested directories are not counted. Managed quota comparisons use
  only the automatically generated, single-link PCAP files.
- Capture SQLite file length, WAL, SHM and rollback-journal bytes, in-use
  database pages and reusable page space, and auto-vacuum mode.
- Separate alert SQLite database and its sidecars (not pruned by
  capture retention).
- Free/used/total space for each containing filesystem; locations on the
  same filesystem are grouped so capacity is not double-counted.
- Configured retention values and the actual startup policy saved by
  the capture supervisor, including the effective PCAP recording switch
  after `--no-pcap`. A changed config or command-line override can differ
  from the last applied policy; the UI shows both when they differ.

The panel reads file metadata, not PCAP payloads. File lengths are
logical byte sizes, not necessarily physically allocated blocks on
sparse/reflink/compressed filesystems. The filesystem readings represent
available space to the API process, not absolute per-container quotas.
Separate mounts need to be visible inside the API container.

The default monitored PCAP directory is `captures/` alongside the API's
capture database. If you use custom capture paths or a separate
filesystem, pass the matching path (as visible to the API) explicitly:

```bash
python3 backend/api.py --database data/zigbee_monitor.sqlite3 \
  --capture-dir /path/to/captures --retention-config config/retention.json
```

With a custom `--pcap-file` outside that directory, point the API at its
parent if you want to measure that file; other unmanaged files there
will also be counted. On Docker, adjust the API bind mount/command if
your files are outside the existing `data/` volume. The panel does not
change any settings, delete files or run vacuum. Restart capture after
editing retention settings to apply them.

### Battery measurement

The capture supervisor extracts standard decoded ZCL Power Configuration
cluster (0x0001) Read Attributes Response (0x01) and Report Attributes
(0x0A) values. For standard attributes:

| Attribute | Meaning | Conversion |
| --- | --- | --- |
| 0x0021 | BatteryPercentageRemaining | Raw 0–200 divided by 2, yielding 0–100% |
| 0x0020 | BatteryVoltage | Raw 0–254 divided by 10, yielding volts |

The 0xff sentinel and out-of-range percentage values are unknown, not
zero. An explicit unknown replaces the previous value for that metric.
The implementation uses cluster-specific TShark fields, not positions
in flattened attribute-ID/data arrays, and skips conflicting repeated
values, writes, configuration commands, explicitly invalid FCS and
truncated frames. A battery reading is associated only with a uniquely
resolved known NWK source (EPID/PAN/NWK), never a destination or a
different network's identically numbered address. It assumes standard
ZCL attribute encoding, not manufacturer-specific reports.

The relevant Wireshark fields are
`zbee_zcl_general.power_config.attr.batt_percentage` and
`zbee_zcl_general.power_config.attr.batt_voltage`. See the [Wireshark
display filter reference](https://www.wireshark.org/docs/dfref/z/zbee_zcl_general.power_config.html)
and the [Zigbee Cluster Library specification](https://csa-iot.org/wp-content/uploads/2019/12/07-5123-06-zigbee-cluster-library-specification.pdf), Power Configuration cluster.
For verification with your own PCAP and Wireshark keys:

```bash
tshark -r capture.pcap -Y 'zbee_zcl_general.power_config.attr.batt_percentage || zbee_zcl_general.power_config.attr.batt_voltage' \
  -T fields -e frame.time_epoch -e zbee_nwk.src \
  -e zbee_zcl_general.power_config.attr.batt_percentage \
  -e zbee_zcl_general.power_config.attr.batt_voltage
```

The example requires the configured network keys if the ZCL traffic is
encrypted. Percentage and voltage are updated independently, with their
own timestamps. No voltage-to-percentage estimate is made, because
battery chemistry and device measurement behavior vary. A stale or missing
percentage is not treated as a healthy battery or a low battery.

Battery classification comes from exported power source metadata,
observed standard battery reports, or a per-device configuration
override. End devices are not automatically assumed to be battery-powered,
and a mains-powered device with battery-backup reports is not classified
as battery-powered unless explicitly overridden. Some devices report
only voltage, very rarely transmit battery values, or use proprietary
clusters. They can still be monitored for inactivity, but standard
percentage alerts require a decoded valid percentage.

### Exporter power source map

Run the existing exporter command again with the same network backups
and shepherd databases. It now generates `zigbee_devices.tsv.power.tsv`
beside the original name and type maps. It contains EPID, PAN, NWK and
`battery` or `mains` when an explicit shepherd.db `powerSource` is
recognized; missing/conflicting data remains unknown. Copy all three maps
to the configured capture location and restart capture. Existing name
and type maps remain compatible, including the Lua plugin. The power
sidecar is optional (automatic report-based battery detection still works).
Coordinator names stay `Coordinator [Instance Name]`.

### Inactivity and low battery alerts

The new rules are in the same `config/alerts.json` as network-health
rules. The configuration is reloaded automatically by the API.
Keep the other existing alert keys and add the following object (or
use the example file from the new version):

```json
{
  "device_monitoring": {
    "battery_low_pct": 20,
    "battery_recovery_margin_pct": 5,
    "battery_max_age_hours": 168,
    "inactivity_hours": 24,
    "inactivity_scope": "all",
    "devices": {}
  }
}
```

| Setting | Meaning |
| --- | --- |
| battery_low_pct | Raise when the latest valid, fresh percentage is at or below this value; null disables it. |
| battery_recovery_margin_pct | Recover at threshold + margin (capped at 100%), e.g. 25% with 20% threshold and 5-point margin. |
| battery_max_age_hours | Do not evaluate a percentage whose report is older than this (default 7 days). |
| inactivity_hours | Alert after this many hours without captured source transmissions; null disables global inactivity. |
| inactivity_scope | all = all uniquely resolved known devices; battery = battery devices; end_device = known end devices plus observed/declared battery devices. |
| devices | Optional per-device overrides keyed by lower-case EPID:PAN:NWK as shown in the device panel. |

The old `alerts.json` is accepted unchanged; the above defaults also
apply when this section is absent. Master `enabled: false` disables the
alert engine but not the device panel. Existing `window_seconds`,
`raise_after`, `clear_after` and `recovery_ratio` settings still apply.
Battery uses the low-going threshold and the separate recovery margin;
inactivity uses the existing high-going rule/recovery ratio. The last
reported percentage is evaluated across consecutive alert windows, not
a requirement for separate repeated battery reports. Battery confidence
ages independently of the transmission timestamp. The worst value of a
low-battery incident is its minimum percentage, not its maximum.

For example, override a sleepy sensor's timeout, explicitly mark another
device as battery-powered, or exempt a button that might stay idle for
days:

```json
"devices": {
  "00124b0000000001:1a62:1111": {
    "battery_low_pct": 15,
    "inactivity_hours": 48
  },
  "00124b0000000001:1a62:2222": {
    "battery_powered": true,
    "inactivity_hours": 72
  },
  "00124b0000000001:1a62:3333": {
    "inactivity_hours": null
  }
}
```

Replace the example identities with values displayed by the dashboard.
Per-device inactivity settings override the global scope and timeout;
null explicitly excludes a device. Since these identities use short
addresses scoped to EPID/PAN, review overrides when a device rejoins or
its address changes.

Inactivity is **absence of captured source frames**, not proof of an
offline device. MAC-only short-address polls/commands count as
transmissions; packets addressed to a device do not. For routed frames,
both the logical NWK origin and the actual known short MAC transmitter
provide activity evidence, so a router forwarding traffic is not
incorrectly marked inactive. Battery values are still attributed only
to the logical NWK source. The capture
must be running with a recent heartbeat, the network must have been
observed on the capture channel, and continuous observation must cover
the configured timeout. A known device that never transmits can be
flagged once its own network has been observed for a full window.
Heartbeat gaps over 30 seconds restart inactivity warmup. If the
capture or network is unobserved, the UI shows missing coverage instead
of a false inactivity alert. Sleeping devices can be healthy despite
long gaps; adjust timeouts to their normal reporting behavior.

The latest device state is bounded to the current session's known
inventory in the capture DB (`device_activity`). It is updated in the
same transaction as the packet, survives packet retention, and does not
require PCAP files. This is a latest-value monitor, not a battery history
chart. On a new capture session the inventory and observations reset;
there is no automatic short-address matching across sessions. A restart
therefore requires fresh battery reports and a new inactivity warmup.
Old packets without this telemetry are not retroactively decoded.
For persisted low-battery and inactivity incidents inspect the existing
alert history. Existing capture-ended/changed/config-changed logic
closes incidents administratively rather than falsely reporting recovery.
If the health alert evaluation window has been pruned, packet-based
health rules pause rather than invent evidence. Battery and inactivity
rules can continue from their independently retained per-device state
while capture remains live.

Both alert metrics use the existing server incidents, browser
notifications, logs and durable MQTT outbox:
`battery_pct` (0–100%, lower is worse) and `inactivity_seconds`
(seconds, higher is worse). Same MQTT topics and event schema as before;
inspect `incident.metric`, `incident.scope_id`, `incident.threshold`,
`incident.last_value` and `incident.last_measurement.observed_at`.
For battery the last field is the last percentage report; for inactivity
it is the last observed transmission (null if never observed).
No new broker configuration is required. Recovery/closure events follow
the existing delivery mechanism.

The dashboard polls `GET /api/device-monitoring` every 5 seconds and shows
all uniquely mapped known devices, including devices not seen transmitting.
Use coordinator, search and status filters; low battery and inactivity
counters show current evidence, while the incident panel includes
debounce and recovery state.

## Storage retention and optional PCAP recording

Packet statistics and raw PCAP recordings can now be managed independently.
The capture supervisor owns retention, so it works with both bare-metal
capture and the optional Docker capture service. The API remains read-only
for capture data; the separate alert database and MQTT outbox are never
pruned by this policy.

### Enable and configure retention

**Automatic deletion is disabled by default on upgrade.** Before enabling
the policy on an existing installation, back up your databases and any
recordings you want to keep. Edit `config/retention.json` and set
`"enabled": true`. The shipped example values are:

```json
{
  "enabled": true,
  "check_interval_seconds": 30,
  "minimum_free_mib": 256,
  "pcap": {
    "enabled": true,
    "max_age_days": 7,
    "max_total_mib": 2048,
    "rotate_mib": 64,
    "rotate_minutes": 60
  },
  "database": {
    "max_age_days": 30,
    "max_rows": 1000000,
    "max_size_mib": 1024
  }
}
```

| Setting | Meaning |
| --- | --- |
| `enabled` | Master switch for automatic deletion, rotation and the free-space guard; false keeps all historical files and rows. |
| `check_interval_seconds` | Check and apply retention at startup and then periodically (1–3600 s). |
| `minimum_free_mib` | Minimum free filesystem space; stop capture with a diagnostic if reserve is breached; 0 disables the guard. Checked after cleanup and approximately every 2 seconds. |
| `pcap.enabled` | Independently enable/disable creation of PCAP files, even when retention is disabled. |
| `pcap.max_age_days` | Delete closed generated PCAP files older than this age (file modification time). |
| `pcap.max_total_mib` | Oldest-first quota across monitor-generated PCAP files in the configured capture directory. |
| `pcap.rotate_mib` | Start a new PCAP before the next record would exceed the segment size. |
| `pcap.rotate_minutes` | Start a new segment on the next received record after this age. |
| `database.max_age_days` | Delete packet rows older than this age based on decoded packet timestamp, across all sessions. |
| `database.max_rows` | Maximum retained packet rows across all sessions, pruning oldest first. |
| `database.max_size_mib` | Soft target for actual SQLite in-use pages (including indexes); prune oldest packet rows in batches to approach the budget. |

All sizes are binary MiB (1,048,576 bytes). An individual age, size, row
or rotation limit of zero disables that limit. The strictest enabled
retention criterion wins. For the PCAP byte quota, configure a positive
rotation size not exceeding the quota. Choose a database history window
larger than your longest alert and analysis windows, and allow for bursts,
WAL and other files. The policy is read at capture startup; restart
capture to apply edits.

```bash
# Host capture, with the project config by default:
python3 backend/capture.py --channel 11
# A different policy file:
python3 backend/capture.py --channel 11 --retention-config /path/to/retention.json
```

Host systemd and the optional Docker capture use the same mounted config
file automatically. Restart the host capture service (or the capture
container when using the overlay):

```bash
sudo systemctl restart zigbee-capture.service
# OR for the optional container:
docker compose -f compose.yml -f compose.capture.yml restart capture
```

### Disable PCAP recording entirely

Set `"pcap": {"enabled": false, ...}` in the configuration, keeping the
other PCAP fields as desired. Alternatively use the command-line override:

```bash
python3 backend/capture.py --channel 11 --no-pcap
```

The whsniff stream still reaches TShark and all decoded packet statistics,
device names, decryption, routing, dashboard, alerts and MQTT continue to
work. No raw file is opened, and the session's database `pcap_path` is NULL.
This option is independent of the master retention switch. If retention
is enabled, old managed PCAPs are still cleaned according to the policy;
disabling recording by itself does **not** delete existing PCAPs.
With recording disabled, later Wireshark replay of that traffic is not
possible.

### How PCAP retention works

Each rotation segment is an independently readable classic PCAP file
with a copy of the global header and complete packet records. Rotation
does not interrupt the decoding stream, start a new database session or
change the packet IDs. Generated files have these names:

```text
zigbee_20261229_120000_123456_ch11.pcap
zigbee_20261229_120000_123456_ch11.part000001.pcap
zigbee_20261229_120000_123456_ch11.part000002.pcap
```

Retention only touches regular, single-link monitor-generated filename
patterns (including the older filenames without microseconds) directly
inside the configured `--output-dir`. It does not recurse, follow
symbolic links, delete arbitrary .pcap files or remove the open segment.
Use a dedicated directory for this monitor and move any recordings you
want to archive out of it. One upgraded capture supervisor owns that
directory through a lock. Stop any previous version before upgrading;
it cannot honor the new lock. As before, only one capture source is
supported.

The quota is checked during maintenance and every rotation. A live
segment can temporarily increase the total above the quota by up to
approximately one segment between checks. Rotation checks file size
and elapsed time when a record arrives (a quiet radio does not produce
empty segments). It recognizes whsniff's classic PCAP stream, including
little/big-endian and micro/nanosecond magic. Unsupported or corrupt
record structures fail safely instead of writing invalid rotated files.
An incomplete final packet record is not stored.

With retention enabled use `--output-dir`, not `--pcap-file`; explicit
PCAP paths are unmanaged and intentionally require retention disabled.
The session stores the path of its initial segment; age/quota retention
can delete that file while later parts remain. Historical packet
analysis uses SQLite, not the existence of the initial PCAP file.

### How SQLite retention works

The capture writer deletes oldest packets in small committed batches
across current and older sessions. It removes closed empty sessions
whose history has been pruned (and their device name/type snapshots),
while preserving the latest session. The last packet ID watermark is
stored before pruning so IDs stay monotonic even if all rows are removed.
The original session start is preserved; `retained_from` records the
conservative earliest retained analysis boundary. The UI displays
retention notices and historical chart ranges are clamped to this
boundary. The overview packet count is now **retained packets**, not
the lifetime capture counter. A partially pruned timestamp is excluded
from analysis to avoid suggesting the missing frames were not transmitted.
If a packet-based alert window crosses a pruned boundary, the monitor
pauses those rules rather than interpreting missing evidence as
recovery. Latest-state battery and inactivity rules can still evaluate
if their independent capture evidence is available.

New capture databases use SQLite incremental auto-vacuum. Periodic
maintenance reclaims free pages in small steps and checkpoints/truncates
the WAL when readers permit it. A database made by an older release may
have auto-vacuum disabled. Deleted rows free pages for reuse but do not
immediately shrink the file. See the SQLite PRAGMA auto_vacuum
documentation: https://www.sqlite.org/pragma.html#pragma_auto_vacuum

For an existing database, perform a **one-time offline conversion** if
you want allocated disk space reclaimed:

1. Stop capture and the API, including systemd/Docker capture as relevant.
2. Run `python3 scripts/backup.py` and keep the verified backup outside
   the retention-managed directory. If already low on space, back up to
   independent storage and free space there first.
3. Ensure free temporary space of at least twice the current database
   size. Run:

```bash
python3 scripts/maintain_storage.py --compact
```

This runs the configured retention (only if enabled), rebuilds the capture
database with incremental vacuum enabled, and leaves WAL mode restored.
Do not run it during a capture or while the API is reading the DB.
For offline pruning without rebuilding, use:

```bash
python3 scripts/maintain_storage.py
```

This requires retention enabled and repeatedly works through the backlog,
which is useful when initially enabling retention on a large DB.
Use the same custom `--database`, `--output-dir`, and
`--retention-config` options as the capture supervisor if needed.

### Disk protection limits

The limits are **operational retention targets, not a hard filesystem
quota**. They are applied in batches; SQLite pages, indexes and WAL,
ongoing reads, in-flight capture, old allocated free pages, alert
history, optional JSONL, manually archived PCAPs and backups can cause
physical usage to exceed the target. Existing database snapshots held by
a long-running read can delay WAL reclamation. The free-space guard stops
capture at the configured reserve if pruning cannot keep up. A Docker
or systemd restart policy may retry while storage is full; address the
storage problem instead of removing the guard. Other programs can still
fill the filesystem independently.

The separate `zigbee_monitor_alerts.sqlite3` stores alert history and
durable MQTT outbox events and is deliberately untouched by capture
retention. Optional `--events-file` JSONL is also not pruned: disable it
in normal production or apply a separate offline rotation/archive plan.
The guard checks the filesystem containing it while capture is running.
Monitor free space, logs and alert outbox size separately. For a strict
absolute disk cap, use a dedicated sized filesystem or OS quota in
addition to the policy.

```bash
df -h data
du -h data/zigbee_monitor.sqlite3* data/zigbee_monitor_alerts.sqlite3*
du -sh data/captures
```

### Coordinator names from the exporter

Coordinator addresses (NWK 0x0000) are now exported as exactly
`Coordinator [Instance Name]`, regardless of friendlyName, model,
manufacturer, custom name or ioBroker object name. The companion type
map identifies them as `coordinator`. If the valid network backup
supplies PAN/EPID but the shepherd.db has no coordinator row, the
exporter adds the protocol-defined coordinator address 0x0000 with that
label. Other device names retain the existing model/assigned-name logic.

With a standard instance label:

```bash
python3 exporter/export_zigbee_epid.py \
  --network zigbee.0 /path/to/shepherd.db /path/to/nvbackup.json \
  --output data/zigbee_devices.tsv
```

The coordinator is `Coordinator [zigbee.0]`. For a custom network label
(e.g. `Home`) use `--instance Home zigbee.0` to choose the real instance
name for the coordinator and object-name lookup. If no mapping is
provided, the network label is used. Add one `--network` per network,
as before. To install into Wireshark also pass `--install`. Regenerate
both TSV files (do not use `--types-only` for renaming) and restart
capture. New sessions use the new names; existing packets and frozen
historical session maps are intentionally not rewritten.


## Dashboard guide — six tabs

The dashboard uses a compact Overview and five specialist tabs, each with
its own related views. All 24 original sortable tables and their columns,
charts, filters and drill-down controls remain available; the new foreign
device inventory brings the total to 25 sortable tables. Click a table
column to toggle ascending/descending order. Each main tab remembers its
last selected view; filters, time ranges, expanded details and selected
devices persist while switching tabs in the same browser session.
Browser Back/Forward, bookmarked hashes and the existing diagnostic links
open the corresponding view.

The screenshots in this guide are generated from the **actual production
React dashboard and FastAPI backend** using a disposable synthetic Zigbee
dataset with two sample coordinators, not household captures, network keys
or MQTT credentials. Counts, timestamps and names are illustrative.

<!-- screenshots-status:start -->
**Screenshot status:** the existing panel images are from the preceding
single-page layout. The tab navigation and new historical-panel images
are pending browser regeneration. The updated screenshot script below
renders all six tabs and individual panels, including Foreign devices,
then refreshes this guide automatically after a successful complete run.
<!-- screenshots-status:end -->

| Main tab | Views |
| --- | --- |
| [Overview](#overview) | Live KPI summary, sampled packet activity, active incidents, network and battery summaries |
| [Traffic](#traffic) | Live traffic · History · Top talkers & heatmaps · Recent packets |
| [Networks](#networks) | Health · Routing topology · Communication graph |
| [Devices](#devices) | Battery & activity · Device history · Device messages · Foreign devices |
| [Alerts](#alerts) | Active alerts · Incident history |
| [System](#system) | Capture & diagnostics · Storage & retention |

See the [complete panel map and navigation behavior](docs/HISTORICAL_DASHBOARD.md#tabbed-dashboard)
for details on query refreshes, historical coverage and bookmarked URLs.

### Overview

Opens by default. The four live cards show retained packets, observed
networks, resolved devices and active incidents. The compact activity
chart uses the recent bounded live packet cache; the full database
history is available under Traffic. The coordinator snapshot counts
active incidents, not overall network health. Battery and alert summary
cards link to their full panels.

![Live summary](docs/screenshots/01-live-summary.png)

The header shows WebSocket connectivity, capture status and channel.
A connected WebSocket does not prove that the radio is capturing; the
capture heartbeat and last packet time are distinct. A retention notice
appears when the selected capture history has been pruned.

### Traffic

<!-- screenshot:23-traffic-tab.png|Traffic tab — live traffic and navigation -->

#### Live traffic — channel airtime

![Channel airtime](docs/screenshots/09-channel-airtime.png)

Shows estimated rolling-channel utilization, milliseconds occupied
and frames with a usable length. The two tables rank estimated usage
by network (including foreign/unresolved traffic) and by source device.
Each captured frame is counted once for its transmitter. The estimate
uses the 250 kbit/s IEEE 802.15.4 physical rate plus six PHY bytes and
does not measure unseen traffic, access contention or actual radio
busy time. If retention shortens the requested window, the denominator
uses the remaining retained time.

#### Live traffic — most active devices

![Most active devices](docs/screenshots/11-most-active-devices.png)

Ranks cross-layer endpoint appearances (NWK where available, WPAN
short-address fallback) and shows device names, network-scoped
identities, layer coverage and status. Because both directions are
counted, the sum is not a unique packet count. Selecting a name
opens Device message details to examine the traffic.

#### History — packet activity

<!-- screenshot:07-packet-activity.png|Historical packet activity -->

Select the past minutes, hours or days (up to 30 days) across all retained
capture sessions on the selected channel. Captured packet counts, coverage,
estimated airtime and diagnostic counters share the selected window.
Intervals with no recorded capture coverage are gaps, not zero activity.

#### History — coordinator and device activity

<!-- screenshot:21-historical-activity.png|Historical coordinator and device activity -->

Compare historical frame counts and rates for identified coordinators
or devices over the selected retained interval. Filter the channel and
coordinator, select devices for comparison and sort the activity table.
The same ExtPANID/IEEE identity rules and coverage limitations apply.

#### Top talkers & heatmaps

<!-- screenshot:20-historical-traffic-patterns.png|Historical top talkers and activity heatmaps -->

Rank historical traffic by recorded frames, bytes or estimated airtime.
Switch between logical NWK origin and physical MAC transmitter; filter
by channel, coordinator and retained time range. Coverage-aware
heatmaps show the local hour of day, weekday, or combined weekday/hour.
Compare recorded counts, rates per observed hour and recorded session
coverage. See [Historical dashboard](docs/HISTORICAL_DASHBOARD.md) for
identity, timezone and missing-data semantics.

#### Recent packets

![Recent packets](docs/screenshots/16-recent-packets.png)

A newest-first live packet list. Search name, address, PAN/EPID,
protocol or decoded message/cluster. Rows show timestamp, source and
destination, message type, protocol, length, and resolution information.
The buffer is intentionally bounded; use the raw PCAP (if enabled) in
Wireshark or SQLite/history APIs for deeper analysis.

### Networks

<!-- screenshot:24-networks-tab.png|Networks tab — health and navigation -->

#### Health — known networks

![Networks](docs/screenshots/10-networks.png)

Network groups are scoped by PAN and Extended PAN identities, with the
exported coordinator label when resolvable. Packet counts and last seen
refer to the retained data in the current capture. Foreign and
ambiguous identities are not silently assigned to your own coordinator.

#### Health — network health overview

![Network health overview](docs/screenshots/03-health-overview.png)

Select a stored session, coordinator, time range and reported quality
metric. The four clickable summary cards distinguish devices needing
attention, poor reported links, excessive route changes and suspected
MAC repeats. Coordinator cards aggregate marked devices (categories
overlap). Threshold controls affect this analysis view only.
Auto quality prefers reported neighbor LQI or link cost; missing data
means limited evidence rather than good health.

#### Health — network health over time

![Network health over time](docs/screenshots/04-health-trends.png)

This is the historical, aligned timeline inside Network health. Select
coordinator comparison or individual devices, optionally a second
device, and a time bucket size. The plots compare captured channel
airtime, estimated retransmission rate, observed hop and advertised
path changes, and proportion of poor measured links over time. Hover
to see sample counts and drag the zoom range to investigate an interval.
Hollow markers indicate incomplete/low-sample estimates; gaps mean no
usable evidence. Routing changes count observations, not guaranteed
route repairs.

#### Health — airtime and health correlation

![Airtime and health correlation](docs/screenshots/05-airtime-correlation.png)

Compare channel utilization with repeat rates or route change rates
using the same full time buckets. Choose total, other or attributed
traffic; choose the health metric, high-airtime split and minimum
route comparisons. The scatter plot shows one point per eligible
bucket. The table shows Pearson r (-1 to +1), paired sample size and
weighted rates below/above the split. N/A means insufficient or
constant evidence. High correlation does not establish causality:
repeated transmissions themselves contribute airtime, and traffic
missed by the sniffer is not represented.

#### Health — device diagnostics

![Device diagnostics](docs/screenshots/06-device-diagnostics.png)

Also inside Network health, this table lists each resolved device and
coordinator, its type, evidence status, worst reported directional
quality, hop/advertised path changes, estimated repeat percentage and
sniffer-side LQI. Filter by attention category or search by name,
address or coordinator; sort by the metric to investigate. Click
History for the corresponding device and window. Reported neighbor
LQI and sniffer LQI measure different things and must not be conflated.

#### Routing topology

![Routing topology](docs/screenshots/12-routing-topology.png)

Shows observed physical MAC hops and reported neighbor evidence,
separately or combined by coordinator. Select a network/focus device,
evidence type, max links, device type and matching behavior, quality
metric or quality band. Node shapes distinguish coordinator, router
and end device; unknown/conflicting roles remain indicated. Link colors
are interpreted against the displayed quality legend; observed and
reported-only links have different styles. Click a link for directional
cost/LQI, latest reports and source route evidence; zoom/pan the graph.
The tables below list evidence, frames and source-route/Route Record
paths. This is a passive view of observed/reported connectivity, not a
complete authoritative dump of live router tables.

#### Communication graph

![Device communication graph](docs/screenshots/14-communication-graph.png)

Directed arrows represent observed logical origin/destination
exchanges, unlike the radio-hop routing topology. Edge labels show
packet counts and principal message types. Filter by time range,
network, focus device, message type, broadcast inclusion, minimum
frames and maximum links. Select an arrow or connection row to inspect
the direction, packet count and message breakdown. Bad-FCS frames and
unassignable traffic are reported separately; the graph does not prove
successful delivery.

### Devices

<!-- screenshot:25-devices-tab.png|Devices tab — battery and activity -->

#### Battery & activity

![Battery and device activity](docs/screenshots/18-battery-device-activity.png)

The summary cards distinguish known devices, battery classification,
fresh low battery readings and confirmed inactivity coverage. Filter by
coordinator, battery/inactivity status or search. Each device row
displays the latest reported or unknown percentage, report time, measured
voltage, last source transmission, timeout and coverage state. Use
Device history to investigate radio activity. Actual raised/recovered
incidents, including battery and inactivity, appear in Automatic alerts.

#### Battery detail — history and adaptive learning

<!-- screenshot:19-adaptive-battery-detail.png|Adaptive battery detail and voltage/percentage history -->

Select Battery detail in a device row to inspect normalized battery events,
reported versus estimated values, reporting intervals, learning status,
historical discharge evidence and lifetime-estimate confidence where
available. Missing values remain unknown; IAS flags are distinct from
numerical battery readings.

#### Device history

![Device link and routing history](docs/screenshots/13-device-history.png)

Choose a capture session and device, then a time range. Cards summarize
radio frames, physical/reported peers, observed hop changes and
advertised path changes. Peer activity shows incoming/outgoing
traffic; select a peer and direction for separate reported neighbor
LQI, sniffer LQI and link-cost plots. The routing change chart and
event timeline enumerate consecutive observed next/last-hop or
advertised source-route transitions; the historical route-record
table shows paths. Empty measurements are gaps, not zeros. This
panel opens from diagnostics, alerts and device details.

#### Device messages

![Device message details](docs/screenshots/15-device-messages.png)

Select a device, window and direction to see outgoing/incoming
endpoint counts, analyzed coverage, estimated source airtime and
message rate. Filter message types and clusters; cluster activity and
security/decryption evidence distinguish decoded commands and secured
frames without decoding claims unsupported by TShark. Click through
to link and routing history. This panel depends on the decoded fields
available for the capture; no raw payload or network key is shown.

#### Foreign devices

<!-- screenshot:28-foreign-devices.png|Foreign devices — address and manufacturer evidence -->

This new view lists observed sources on PAN IDs not present in the
capture's frozen device map. Choose a retained time range (up to 30 days),
channel and PAN ID, and search by address, IEEE, manufacturer, vendor or
model. Sort every column. Counts refer to captured source frames, not
unique application messages. Rows are scoped to capture session, channel
and PAN, so foreign short addresses are never treated as persistent IDs.
IEEE-only observations have their own rows; ambiguous or conflicting
identities do not receive inferred vendor labels.

Additional identity evidence is shown only when available:

- **Reported manufacturer / model** — standard decoded Basic cluster
  attributes 0x0004 and 0x0005, not a guessed retail name.
- **IEEE vendor (inferred)** — offline IEEE address-prefix assignment,
  which may identify a module/chip supplier rather than the retail brand.
  An IEEE source seen in a direct security header is explicitly labeled
  as a hint, not an authenticated identity.
- **Advertised ExtPANID** — beacon evidence on the same session and PAN,
  not proof that each source belongs to that ExtPANID. Multiple IDs are
  shown as conflicting.
- **Direct LQI**, frame counts and first/last observation — sniffer-side
  observations, not link quality measured by the foreign device or
  evidence of its present availability.

To enable vendor inference, run once on the existing capture host with
Wireshark/TShark installed, from the project directory:

```bash
mkdir -p config
tshark -G manuf > config/ieee_manufacturers.txt
```

The optional file is read by the API from the existing read-only config
mount, with longest matching IEEE /24, /28 or /36 prefix. It is not
downloaded or bundled by ZigbeeMonitor; no online address lookup is made.
No restart is required when the file is added or updated. Direct API
installations may supply `--manufacturers-file /path/to/manuf`.

Most foreign networks are encrypted and may expose only short addresses.
No device queries, joins, key discovery or additional Zigbee messages
are generated. A foreign PAN is not an intrusion or authorization
decision. A foreign network sharing a known PAN ID cannot reliably be
distinguished by the existing resolver; if no device map is configured,
all unrecognized PANs are classified as foreign. Other 802.15.4 traffic
can also be seen. Missing values are unknown, not zero or guessed.

Upgrade the capture writer to record the additional evidence; the read-only
API still works with earlier retained rows (short-address observations
only). The new columns follow existing packet retention, including with
PCAP generation disabled.

### Alerts

<!-- screenshot:26-alerts-tab.png|Alerts tab — active incidents and navigation -->

#### Active alerts

![Automatic network alerts](docs/screenshots/02-automatic-alerts.png)

The API evaluates configured completed windows independently of any
historical filters in the browser. Cards show active alerts, pending
threshold breaches, monitor state and the last evaluation. MQTT delivery
shows broker status, pending events and last publication when enabled.
Filter incidents by scope, metric or device; inspect latest/threshold
values, peaks, timestamps and evidence. Use Device history or Health
trends to investigate. Expand Alert configuration to view active
rules and Alert history for finished incidents; optional browser
notifications are separate from MQTT. Edit `config/alerts.json` for
monitor rules, not the visualization's health filters. Insufficient
or pruned evidence never proves recovery.

#### Incident history — alerts and recoveries

<!-- screenshot:22-alert-recovery-timeline.png|Historical alert and recovery timeline -->

Select a retained time range; filter by coordinator, scope, issue and
outcome. Inspect the incident timeline, duration, recovery evidence and
sortable incident table. Historical coverage and monitor gaps remain
explicit; a missing recovery is not inferred as healthy.

### System

<!-- screenshot:27-system-tab.png|System tab — capture and diagnostics -->

#### Capture & diagnostics

![Error counters](docs/screenshots/08-error-counters.png)

Malformed indicates dissector-flagged protocol errors; truncated means
the captured bytes are shorter than the expected frame; expert info
covers Wireshark notes/warnings and is not necessarily a failure.
Incorrect FCS counts explicitly invalid IEEE 802.15.4 checksums. N/A
for FCS means the sniffer/dissector has provided no usable FCS status;
it does not mean zero errors. These live counters cover retained packets in
the latest session and do not measure capture-dropped frames. Their
historical counterparts appear in the packet activity panel.

#### Storage & retention

![Storage and retention](docs/screenshots/17-storage-retention.png)

Inspect capture files, SQLite's actual file lengths including WAL and
reusable space, alert database size, free filesystem capacity and
retention settings. The usage bars compare managed file lengths and
in-use database pages to policy targets. The configured and applied
policies are distinct when a restart or CLI override is involved. Storage
statistics in this example use the disposable demo filesystem.

#### Reproduce the screenshots

The optional script `scripts/generate_dashboard_screenshots.py` creates
a temporary synthetic capture database, serves the compiled dashboard
on a loopback-only port via FastAPI and captures all six tabs and the
individual panels with Playwright. No project data or credentials are
read. On a successful full run, it replaces the 28 screenshot images
and fills the screenshot slots and status in this README. An incomplete
run preserves the previously saved images; a custom `--output` directory
does not edit this README. Install Playwright as a development-only
dependency and build the frontend first:

```bash
(cd frontend && npm ci && npm run build)
python3 -m pip install -r requirements-dashboard.txt playwright
python3 -m playwright install chromium
python3 scripts/generate_dashboard_screenshots.py
# Or --chromium /path/to/chromium
```


---


## Production deployment with Docker Compose

This deployment packages the existing React dashboard, FastAPI/WebSocket
server, persistent health alerts and MQTT publisher. It preserves the
single-radio capture architecture and the existing SQLite schema/history;
no database reset or change to the Zigbee export format is necessary.

### Architecture

```text
USB sniffer -> whsniff -> capture supervisor -> raw PCAP + SQLite WAL
                                      |
                                      v
                      FastAPI (read-only capture queries)
                      |    separate alert DB / MQTT outbox -> ioBroker broker
                      v
                  Nginx (static dashboard + REST/WS proxy)
                      |
                      v
                    browser
```

By default only `api` and `web` run in Compose. The capture supervisor
remains on the Linux host, where the already working whsniff/TShark setup
and Wireshark workflow are preserved. An optional `compose.capture.yml`
overlay also runs capture inside a container. **Select exactly one
capture owner for a USB sniffer and database.** The API is a single process
with one alert worker and MQTT publisher; do not scale it to replicas.
Keep SQLite and its WAL on a local filesystem, not a network filesystem.

### Updating an existing installation

1. Stop the old capture supervisor and API before changing files. Stop any
   existing systemd capture service, if applicable. Keep your original
   directory or a backup copy. Do not start two capture processes.
2. Extract the new release into your project directory, keeping the
   existing `data/`, `config/alerts.json`, `config/zigbee_keys.json`,
   `config/mqtt.json` and associated private files. Review any existing
   local configuration before replacing it. The ZIP contains no actual
   network keys, MQTT passwords, device export, or capture database.
3. Docker Engine with Docker Compose v2 is needed (including support for
   long bind-mount syntax). From the project root:

```bash
mkdir -p data/captures
cp -n .env.example .env
id -u
id -g
# Edit .env to match the UID and GID owning your current files.
chmod 600 .env
docker compose config --quiet
docker compose up -d --build
docker compose ps
```

For example, if the user ID and group ID are both 1000, the default is
already correct. Ensure that this numeric UID/GID can read the device map,
read/write the two SQLite files and their parent directories, and read the
configuration; never fix this by making keys/databases world writable or
starting the API as root. The bind mounts deliberately will not create
missing directories as root. Existing raw capture files stay available on
the host even after the containers are removed.

4. Start the capture on the host as your normal user, in the same project
   directory. Use your actual Zigbee channel and existing keys/map paths.

```bash
python3 backend/capture.py --channel 11
# Optional decoded events (can grow very large):
# python3 backend/capture.py --channel 11 --events-file data/events.jsonl
```

5. Open **http://127.0.0.1:8080** in your browser. The production dashboard
   serves the compiled static files; no Node.js, npm dev server or separate
   browser CORS configuration is needed on the host. REST and WebSocket
   calls use the dashboard origin automatically, including wss:// when
   served behind HTTPS. Your Vite development workflow still works,
   with its existing port 5173 and API port 8000.

### Smoke tests and operations

```bash
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/readyz
curl -fsS http://127.0.0.1:8080/api/health
curl -fsS http://127.0.0.1:8080/api/status
curl -fsS http://127.0.0.1:8080/api/alerts
docker compose logs --tail=100 api web
```

- `/healthz` is web-process liveness; the API container has its own internal
  `/healthz` check. Docker health checks do not automatically restart an
  unhealthy but still running process.
- `/readyz` checks that the capture DB and required tables are readable.
  It returns 503 before the first capture; the web UI and API process
  can still start. It remains ready for a stopped capture with readable
  history. `/api/health` includes the capture status as before.
- The capture supervisor writes a heartbeat even if there is no RF traffic.
  `/api/status` reports `stale` after 30 seconds without a current heartbeat;
  this is distinct from a quiet channel. Older capture versions lacking
  heartbeat data retain their legacy status behaviour. Alert evaluation
  pauses while the heartbeat is stale rather than claiming recovery.
- Unexpected capture EOF, disk or pipeline failures result in a nonzero
  exit. A clean SIGINT/SIGTERM closes the session; a restart recovers an
  unfinished session using last committed packet evidence. A lock adjacent
  to the DB prevents another new-version supervisor from writing to the
  same DB. The lock file can remain on disk; do not unlink it while capture
  is running. It cannot protect against older versions that ignore the lock.
- PCAP names include microseconds. An existing explicit
  `--pcap-file` is never overwritten. With retention enabled use managed
  output filenames and automatic segment rotation instead. Decoded data is committed at least
  every two seconds under ordinary operating conditions, even with sparse
  traffic; a blocked/failing disk can cause a stale heartbeat.
- Docker restarts processes that exit (`unless-stopped`); the JSON
  container logs are bounded to three 10 MB files per service. The alert
  and MQTT outbox databases are retained across service restarts.

```bash
# Restart dashboard and alert publisher (capture can keep running):
docker compose restart api web
# Rebuild after installing a code update:
docker compose up -d --build
# Stop services without deleting bind-mounted data:
docker compose down
# After a clean stop, use Wireshark on the host to open data/captures/*.pcap.
```

### Auto-starting host capture (recommended)

The example `deploy/zigbee-capture.service` is a systemd unit template.
It keeps capture separate from the dashboard, restarts on errors and uses
the non-root capture user. Before installation:

- Grant **only the intended sniffer** read/write access to the capture user
  or a dedicated group using your distro's persistent udev rules. Identify
  the correct vendor/product (and serial if available) via `lsusb` and
  `udevadm info`; do not grant world-write access to all USB devices.
  Test `python3 backend/capture.py --no-sudo --channel 11` manually first.
- Edit the template's user, group, working directory, executable paths and
  channel to match your installation, including the `ReadWritePaths`
  directory. Create that directory first. The sample uses
  `/opt/zigbee-monitor`; do not install it unchanged if you use another path.
- If the established host setup requires sudo, the original interactive
  command still works. For an unattended, specifically authorized host
  deployment, the new `--sudo-noninteractive` only uses `sudo -n whsniff`
  and never asks for credentials. Any sudoers policy must be narrowly
  scoped to a trusted root-owned whsniff binary and the intended channel;
  do not permit passwordless arbitrary commands. The provided sandboxed
  systemd unit intentionally uses `--no-sudo`, not sudo.

```bash
sudo install -m 0644 deploy/zigbee-capture.service /etc/systemd/system/zigbee-capture.service
sudo systemctl daemon-reload
sudo systemctl enable --now zigbee-capture.service
systemctl status zigbee-capture.service
journalctl -u zigbee-capture.service -f
```

Enable Docker startup at boot according to your distro if it is not already
enabled. On a capture failure, check the systemd log; restarting the
dashboard is not a substitute for restoring access to the radio.

### Optional: capture in Docker on Linux

This option is for a functioning libusb-based `whsniff` executable
(see https://github.com/homewsn/whsniff). The capture Dockerfile installs
TShark and libusb but deliberately does **not** download a third-party
sniffer binary or firmware. Supply your trusted, executable Linux whsniff
binary compiled for the container architecture and compatible with Debian
Bookworm's libraries (or rebuild it for Bookworm). A binary compiled on
a newer distribution may fail because of a newer glibc dependency; use
the host capture deployment if that happens.

1. Stop the old host supervisor/service before enabling the overlay.
2. Use `lsusb` to identify the sniffer only. For a device at bus 001,
   device 005, its Linux path is `/dev/bus/usb/001/005`. Check the
   mapped device permissions using `ls -l` and `stat -c '%g' /dev/bus/usb/001/005`.
   Use your actual path and group in the .env file, ensure the group has
   the required read/write permissions on that device and supply the
   absolute path of your trusted whsniff binary.
3. Example additions to .env (replace values):

```dotenv
ZIGBEE_CHANNEL=11
ZIGBEE_USB_DEVICE=/dev/bus/usb/001/005
ZIGBEE_USB_GID=1000
ZIGBEE_WHSNIFF_BIN=/usr/local/bin/whsniff
```

```bash
docker compose -f compose.yml -f compose.capture.yml config --quiet
docker compose -f compose.yml -f compose.capture.yml up -d --build
docker compose -f compose.yml -f compose.capture.yml ps
docker compose -f compose.yml -f compose.capture.yml logs -f capture
```

The overlay maps only the named device (read/write), drops Linux
capabilities, has no network access, runs whsniff directly (no sudo),
and runs TShark as that same unprivileged user. It does not expose the
whole USB bus or use privileged mode. This requires a Linux host and
a compatible Docker device mapping/USB permission setup (rootless Docker,
user namespaces, Docker Desktop and different sniffer implementations may
require a different configuration). USB re-enumeration after unplugging
or rebooting can change the bus/device path; update .env and recreate
capture, or prefer the more portable host service. The existing capture
options can be added to the overlay's command, including an optional
events file. Use the same two `-f` arguments for `logs`, `stop`, `down`
and upgrades when running this overlay.

### MQTT from Docker

The API image already includes Paho MQTT. Keep your existing
`config/mqtt.json` and `config/alerts.json`. Set the MQTT host to an
address resolvable and reachable **from the API container**. The address
127.0.0.1 now refers to the API container itself, not the physical host or
ioBroker. Use your broker's LAN hostname/address or a deliberately shared
Docker network and broker service name; use TLS and a dedicated
publish-only credential where supported. The existing topic prefix,
retained state and QoS 1 outbox behavior are unchanged.

For production, an additional credential option reads the password
from a private file rather than an environment variable or inline JSON:

```json
{
  "enabled": true,
  "host": "iobroker.local",
  "port": 8883,
  "client_id": "zigbee-monitor",
  "topic_prefix": "zigbee-monitor",
  "username": "zigbee-monitor",
  "password_file": "mqtt-password.txt",
  "tls": true,
  "ca_file": null
}
```

Use the broker's actual hostname/port/TLS configuration. If the broker
uses a private CA, set `ca_file` to the relative filename of the CA
certificate in config/. Both file paths above are resolved relative to
the MQTT JSON file. Create `config/mqtt-password.txt` owned by the
capture/API UID, mode 0600, with the password on one line. Both files are
read-only bind mounted; the password filename and contents are not
included in API MQTT status. Do not set both password_file and password_env.
The previous environment-based setup still works for
`"password_env": "ZIGBEE_MQTT_PASSWORD"` (export it prior to starting
Compose, or use the private .env file). For a different variable name
add it to the API environment explicitly. File-based credentials are
preferred because environment variables may be exposed by Docker inspect.
After changing configuration or credentials run `docker compose restart api`
(or recreate the API if container environment variables changed).

### Data protection, backup and lifecycle

Persistent files:

| Path | Purpose |
| --- | --- |
| data/zigbee_monitor.sqlite3 | All capture sessions and decoded packet metadata |
| data/zigbee_monitor_alerts.sqlite3 | Alert history, active incidents and MQTT outbox |
| data/captures/ | Original PCAP capture files |
| data/zigbee_devices.tsv and *.types.tsv | Exported network/device metadata |
| config/ | Alert thresholds, keys and MQTT configuration |

The capture database is opened read-only by the API; the API needs the
writable data mount for its separate alert database and SQLite WAL support.
Use a dedicated local disk with adequate space, and monitor it:

```bash
df -h data
du -sh data/captures data
python3 scripts/backup.py
# Or choose an external, private backup destination:
# python3 scripts/backup.py --output-dir /path/to/private-backups
```

The backup script uses SQLite's online backup API (including committed
WAL data) for each existing database, verifies SQLite integrity, and writes
a manifest with SHA-256 checksums. Backups of the two databases are
individually consistent, not a joint atomic transaction. For a complete
point-in-time backup stop both capture and API, run the script, and copy
data/captures/, the device map and config/ separately to encrypted
storage. PCAPs, decrypted metadata, keys and MQTT credentials are
sensitive. The script does not copy keys or packet recordings.

To restore, stop capture and API, preserve the current files and WAL/SHM
sidecars as a backup, replace both database files from verified backups
and remove only the **old** corresponding sidecars while processes are
stopped. Restore matching config/device maps and PCAPs, ensure ownership
and permissions are correct, then restart services. Do not copy a live
SQLite main file alone or mix old WAL/SHM sidecars with a restored DB.
Test restore on an isolated copy first. A restored MQTT outbox can
republish historical events; consumers should deduplicate by event_id.

Automatic packet/PCAP deletion remains off until you enable the policy described
in **Storage retention and optional PCAP recording** above. Alert history and
MQTT outbox data are retained deliberately. The existing
database and PCAP recordings will grow with traffic; the optional JSONL
file also grows continuously. Establish a disk-space alert and an archive
schedule appropriate for your volume. For planned rotation, stop capture
and API, take a complete archive, then start a new database/recording
directory (keeping the alert DB/outbox separately if appropriate).
The dashboard queries only the configured database; archives can be
opened independently. Avoid deleting active PCAPs or purging packets
directly from a live database. Long-running high-volume use still needs
local capacity/load testing and an operational retention policy.

### Security and maintenance

- The dashboard binds to loopback by default. Only Nginx is published;
  FastAPI is not exposed as a host port. No Vite development server,
  root capture/API/dashboard process, privileged Docker container or
  Docker socket mount is required.
- The application has no built-in authentication. For remote use place it
  behind an **authenticated HTTPS reverse proxy or VPN** with restricted
  access to your trusted network; preserve the browser Host header and
  forward WebSocket upgrade headers. Keep the loopback binding when the
  reverse proxy runs on the same host. Do not expose port 8080 directly
  to the internet or assume CORS provides authentication.
- The production API disables cross-origin browser CORS and rejects
  mismatched WebSocket origins; clients without Origin are allowed for
  machine access. The production reverse proxy has basic security
  headers, cache control and bounded request logs without query strings.
  The frontend uses local/system fonts rather than remote font downloads.
- Images use a narrow Docker context allowlist; real configurations,
  PCAPs, SQLite databases and credentials are mounted at runtime only.
  Python production dependencies are pinned to the tested versions,
  frontend dependencies use npm ci and the existing lock file. Base-image
  tags are maintained upstream, not immutable digests; rebuild and run
  tests periodically and scan images/dependencies for your environment.
- Health checks and heartbeats measure service/database availability,
  not RF capture completeness. A single radio cannot guarantee complete
  observation of every device. Monitor disk space, container/host logs,
  last packet time, capture heartbeat, MQTT connection and outbox size.
  Do not run redundant alert publishers with the same client ID.

### Production regression checks

```bash
python3 -m pip install -r requirements-test.txt -r requirements-mqtt.txt
python3 -m unittest discover -s tests -q
cd frontend
npm ci
npm run build
node --test tests/*.test.cjs
```

The new backend tests exercise exclusive capture ownership, stale
heartbeat/readiness, same-origin WebSockets, a simulated capture pipeline
including quiet-period flushes and SIGTERM, backup integrity, MQTT password
file handling and static Compose defaults. The real radio and Docker
daemon remain deployment-environment checks: run the smoke test commands
above once with your actual hardware and MQTT broker. A successful
application-level test does not certify the USB overlay on every Linux
distribution.

---


This project starts one Nordic `whsniff` capture, feeds its PCAP stream to TShark,
and saves the raw capture and optional normalized JSON Lines events. The
SQLite-backed FastAPI/WebSocket service and browser dashboard provide live
network/device statistics, observed airtime and per-device protocol intelligence.
The original milestone notes below document the implementation history.

## Requirements

- Linux
- Python 3.10 or newer (standard library only)
- Nordic `whsniff` executable available in `PATH`
- Wireshark command-line tools, including `tshark`
- `sudo` access for `whsniff`

On Debian/Ubuntu, install TShark with:

```bash
sudo apt update
sudo apt install tshark
```

If Wireshark is already installed, TShark may already be present. Check:

```bash
tshark --version
whsniff --help
```

The script does not run TShark or the Python supervisor as root.

## Run

From the project directory:

```bash
python3 backend/capture.py --channel 11
```

The first run calls `sudo -v`, which may prompt for your password in the
terminal. The capture is then started with `sudo -n whsniff`; only that
process receives root privileges.

Specify an output directory:

```bash
python3 backend/capture.py \
  --channel 11 \
  --output-dir data/captures
```

Also write decoded packet events as JSON Lines:

```bash
python3 backend/capture.py \
  --channel 11 \
  --output-dir data/captures \
  --events-file data/events/session.jsonl
```

Print each decoded packet event to stdout:

```bash
python3 backend/capture.py \
  --channel 11 \
  --print-events
```

Stop with `Ctrl+C`.

## Output

Each run creates a PCAP file similar to:

```text
data/captures/zigbee_20261227_213000_ch11.pcap
```

When `--events-file` is supplied, decoded packet records are appended to that
JSONL file. Each event contains:

- capture channel
- timestamp, frame number and frame length, when exposed by TShark
- protocol stack
- IEEE 802.15.4 PAN/address fields, when decoded
- Zigbee NWK source/destination and selected APS/ZCL fields, when decoded
- normalized message layer/type, cluster and command IDs, attribute IDs and security evidence

Full TShark EK is no longer included in JSONL by default because decrypted
records can expose keys or private payloads. For local diagnostics only, add
`--include-sensitive-ek` together with `--events-file` to include the full
`TShark` object under `tshark` in the permission-restricted event file. See the
privacy notes in the device message analysis section below.

## User-context permissions

Run the Python script as your normal user:

```bash
python3 backend/capture.py --channel 11
```

It requests sudo authentication with `sudo -v`, then starts only `whsniff`
with `sudo -n`. TShark reads the capture stream from standard input and does
not need direct access to the Nordic USB device.

Do not start the entire application with `sudo`, and do not start a second
`whsniff` process while this supervisor is running.

If you prefer a passwordless command, configure a narrowly scoped sudoers
rule for the exact `whsniff` executable and permitted channel arguments.
Do not grant broad passwordless sudo access to Python, TShark, or a shell.

## Validate a saved capture

Open the generated PCAP in Wireshark:

```bash
wireshark data/captures/zigbee_YYYYMMDD_HHMMSS_ch11.pcap
```

Check that TShark can read it:

```bash
tshark -r data/captures/zigbee_YYYYMMDD_HHMMSS_ch11.pcap -q \
  -z io,phs
```

Inspect decoded fields:

```bash
tshark -r data/captures/zigbee_YYYYMMDD_HHMMSS_ch11.pcap \
  -T fields \
  -e frame.number \
  -e frame.time_epoch \
  -e frame.protocols \
  -e wpan.src_pan \
  -e zbee_nwk.src \
  -e zbee_nwk.dst
```

## Current scope and known limitations

- One sniffer and one channel per running supervisor.
- One PCAP file per session; file rotation is not implemented yet.
- No network/device name resolution in this milestone.
- No persistent statistics database or browser dashboard yet.
- EPID association and device attribution will be added in the resolver milestone.
- Original milestone retained TShark EK in full; current releases include only
  normalized events by default (see the privacy note below).
- FCS/checksum status depends on what the sniffer supplies and what the
  Wireshark dissector can validate. It must be verified against actual captures.
- A capture that ends unexpectedly is reported through process exit status
  and stderr. Automatic restart/reconnect is a later milestone.

## Troubleshooting

### `tshark: command not found`

Install the Wireshark command-line tools, then verify `tshark --version`.

### `whsniff: command not found`

Install the Nordic sniffer tools or pass the executable location:

```bash
python3 backend/capture.py --whsniff /absolute/path/to/whsniff --channel 11
```

### `sudo authentication failed`

Run `sudo -v` manually, resolve the authentication issue, then retry.

### No packets are decoded

1. Confirm the sniffer is on the channel used by the Zigbee network.
2. Check that the nRF device is connected and supported by `whsniff`.
3. Check the `whsniff` and `tshark` diagnostic messages.
4. Open the saved PCAP in Wireshark to determine whether packets were captured
   but not dissected.

### Permission errors opening the USB device

The supervisor intentionally gives root privileges only to `whsniff`.
Check the Nordic tool's USB permissions and udev setup. Do not solve this by
running the complete monitor or Wireshark GUI as root.


### TShark stdin mode and permissions

The supervisor feeds the binary PCAP stream to TShark with `-r -` (read a
capture file from standard input). It deliberately does **not** use `-i -`,
which asks TShark to open a capture interface and can invoke `dumpcap`.
The TShark subprocess uses binary pipes so PCAP bytes are not converted to text.
Only `whsniff` is run through `sudo`.


## Milestone 2: packet analysis and SQLite

The capture process now normalizes TShark EK records, resolves source and
destination NWK addresses against the four-column TSV exported by
`export_zigbee_epid.py`, and stores normalized packet records in SQLite.

Expected device-map columns:

`EXT_PAN_ID<TAB>PAN_ID<TAB>NWK_ADDRESS<TAB>DEVICE_NAME`

Put the exported file at `data/zigbee_devices.tsv`, or pass another path with
`--device-map`. The default database is `data/zigbee_monitor.sqlite3`.

Example:

```bash
mkdir -p data
python3 /path/to/export_zigbee_epid.py \
  --network zigbee.0 /path/to/shepherd.db /path/to/nvbackup.json \
  --output data/zigbee_devices.tsv

python3 backend/capture.py --channel 11 \
  --device-map data/zigbee_devices.tsv \
  --database data/zigbee_monitor.sqlite3 \
  --events-file data/events/session.jsonl
```

If the map is absent, capture still works and records devices as unresolved
or foreign where PAN information permits. A PAN ID associated with multiple
configured EPIDs is marked `ambiguous_network`; the resolver never guesses
which EPID is correct. The Extended PAN ID is not present in ordinary Zigbee
data frames.

SQLite stores one normalized row per packet and a capture-session record.
Useful columns include PAN/EPID, source/destination NWK addresses and resolver
statuses, frame type, APS/ZCL cluster, packet length, LQI/RSSI when exposed by
TShark, and expert/truncation indicators. FCS status is recorded only if
TShark exposes a corresponding field; absence is not treated as a checksum
pass or failure.

Run the included unit tests:

```bash
python3 -m unittest discover -s tests -v
```

This milestone is an initial analyzer, not yet the web dashboard. Field
availability varies by Wireshark version and packet type; raw TShark EK can
be collected explicitly for private, local field-mapping refinement.


### Analyzer correction: nested EK fields and MAC-only frames

TShark EK output groups fields under protocol objects such as `frame` and
`wpan`; the analyzer now searches those nested objects. PAN-ID compression
can omit the source PAN field, so the destination PAN is used when present.
For MAC-only frames that have no Zigbee NWK header, source/destination
802.15.4 short addresses are retained separately and can be used as a
secondary lookup against the configured NWK address map. The event records
whether resolution used `nwk` or `wpan_short`.

Protocol-specific fields such as APS/ZCL clusters remain NULL for MAC-only
frames. Frame timestamps are stored as Unix seconds, including ISO-formatted
TShark timestamps. Existing historical rows are not rewritten; use a new
database file for a clean comparison after installing this update.


### Cross-layer device aggregation

WPAN short addresses (`src_mac16` / `dst_mac16`) and Zigbee NWK addresses
(`src_nwk` / `dst_nwk`) now resolve to the same canonical 16-bit address when
both are present in the device map. The resolver prefers the NWK field when
available and falls back to the WPAN short address for MAC-only frames.

For a uniquely identified network, each endpoint receives a stable
`device_key` composed of EPID, PAN ID, and the canonical 16-bit address.
SQLite stores this key in `src_device_key` / `dst_device_key`; source-device
statistics group by this key, so WPAN-only and NWK packets contribute to one
device total. `src_nwk`, `src_mac16`, and `src_address_layer` remain separate
for protocol-layer diagnostics. The JSONL `resolution.source` and
`resolution.destination` objects include `device_key` and `canonical_nwk`.

Aggregation is deliberately disabled when the PAN maps to multiple EPIDs,
or when the endpoint cannot be attributed to a uniquely identified network.
This prevents accidental merging of identical short addresses across
different Zigbee networks. New SQLite columns are added automatically;
historical rows are not retroactively re-resolved, so use a fresh database
to compare complete totals after this update.


## Milestone 3 — FastAPI / WebSocket live dashboard API

This milestone adds a read-only HTTP/WebSocket service over the existing SQLite
statistics database. **It does not start `whsniff`, TShark, or another capture.**
Keep the existing capture supervisor running in one terminal; run the API in a
second terminal.

### Install dashboard dependencies

From the project directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dashboard.txt
```

### Start the capture supervisor

Use the same command you already validated, for example:

```bash
python3 backend/capture.py \
  --channel 11 \
  --device-map data/zigbee_devices.tsv \
  --database data/zigbee_monitor.sqlite3 \
  --events-file data/events/session.jsonl
```

### Start the API (second terminal)

```bash
source .venv/bin/activate
python3 backend/api.py \
  --database data/zigbee_monitor.sqlite3 \
  --host 127.0.0.1 \
  --port 8000
```

Open `http://127.0.0.1:8000/docs` for the interactive API reference.

### REST endpoints

| Endpoint | Purpose |
|---|---|
| `GET /api/health` | API and database health |
| `GET /api/status` | Capture state, current session, packet/error totals |
| `GET /api/snapshot` | Initial dashboard state: status, networks, devices, recent packets |
| `GET /api/networks` | Networks grouped by PAN ID and EPID |
| `GET /api/devices?limit=100` | Device endpoint activity, with cross-layer totals |
| `GET /api/packets?limit=100` | Latest packet records |
| `GET /api/packets?limit=100&after_id=123` | Records with a larger database packet ID |
| `GET /api/errors` | Malformed, truncated, expert and FCS-field-presence counts |
| `WS /ws/live` | Live snapshot, packet messages and periodic status messages |

### WebSocket message types

On connect, `/ws/live` sends one message with `type: "snapshot"`. It then
streams each new packet as `type: "packet"` and sends a `type: "status"`
message approximately every two seconds. The browser should reconnect after a
disconnect and use the fresh snapshot as its new baseline.

Example browser client:

```javascript
const ws = new WebSocket("ws://127.0.0.1:8000/ws/live");

ws.onmessage = (event) => {
  const message = JSON.parse(event.data);

  if (message.type === "snapshot") {
    // Replace dashboard state with message.status, message.networks,
    // message.devices and message.recent_packets.
  } else if (message.type === "packet") {
    // Append message.packet; keep the UI list bounded.
  } else if (message.type === "status") {
    // Replace status cards and counters.
  }
};

ws.onclose = () => {
  // Reconnect with exponential backoff in the browser application.
};
```

The API opens SQLite in read-only mode. SQLite WAL allows the capture process
to keep writing while the API reads committed records. Packet messages are
tailed by monotonically increasing database row ID. Device totals combine
source and destination endpoint appearances and retain separate NWK and
WPAN-short packet counts.

**FCS note:** `fcs_status_present` means the capture/database contains an FCS
status field; it is not itself a count of invalid checksums. The API does not
claim checksum validity where the capture source does not provide it.

For access from another machine on a trusted LAN, use `--host 0.0.0.0` and
restrict access with your firewall. This first API milestone has no user
authentication or TLS and should not be exposed directly to the public internet.

### Tests

```bash
python3 -m unittest discover -s tests -v
```


### Error statistics: interpretation and limitations

The current `GET /api/errors` and `/api/status` responses expose these counters:

| Field | Meaning | Important limitation |
|---|---|---|
| `malformed` | Packets flagged by the analyzer as malformed. | This is a protocol/dissector indication; it does not by itself prove a radio reception problem. |
| `truncated` | Packets flagged as truncated. | May indicate incomplete capture data or a frame shorter than expected. |
| `expert` | Packets for which Wireshark/TShark exposed expert information. | Expert information includes warnings and notes; it is not necessarily a fatal decoding error. |
| `fcs_status_present` | Packets for which an FCS status value was recorded. | This counts presence of an FCS status, **not invalid FCS values** and not successful checksum validations. |

For dashboard interpretation, it is useful to think in three groups:

1. **Capture health** — packet loss/drops and truncation. The current API does not yet expose a capture-drop counter; do not infer one from packet totals.
2. **Frame integrity** — valid, invalid, or unavailable FCS. The current API only reports whether an FCS status value is present. It does not yet split valid and invalid FCS counts.
3. **Protocol analysis** — malformed packets and expert information. These describe what the dissector/analyzer observed, not necessarily a radio fault.

A statistic should be shown as `0` only when it was measured and its count is zero. If the capture source or current database schema does not provide the underlying measurement, show **N/A / Not available**, not zero. In particular, do not interpret `fcs_status_present = 0` as “zero bad checksums”; it means no FCS status values were recorded.

### Milestone 4 — Browser dashboard UI

The `frontend/` directory contains a Vite + React + TypeScript dashboard. It connects to the existing API over HTTP and `/ws/live`; it does not launch or control the capture process.

### Start the browser UI (third terminal)

Install Node.js 18+ first, then:

```bash
cd frontend
npm install
npm run dev
```

Open the local URL printed by Vite (normally `http://127.0.0.1:5173`). Keep the capture supervisor and FastAPI service running in their own terminals. For configuration and production-build instructions, see `frontend/README.md`.


## Coordinator names and incorrect FCS

The Networks table shows a coordinator name only when the device map contains
an entry for that network's exact Extended PAN ID and PAN ID with NWK short
address `0x0000` (the coordinator address). Use the four-column TSV format:

`EXT_PAN_ID<TAB>PAN_ID<TAB>0000<TAB>Coordinator name`

No name is guessed when that entry is absent.

**Incorrect FCS** counts only frames for which TShark explicitly reports an
invalid IEEE 802.15.4 FCS (`wpan.fcs_ok = false`, or equivalent false/invalid
values). If the capture contains no FCS status values, the dashboard displays
`N/A`, not zero. Existing packet rows are not retroactively reclassified;
restart the capture process after updating the project so new rows use the
coordinator-name field.


## Estimated channel airtime

The dashboard exposes `GET /api/airtime?window_seconds=60` and displays a
rolling 60-second estimate by network and transmitting device. It estimates
each frame as `(captured frame length + 6 PHY bytes) * 8 / 250000` seconds,
using the 2.4 GHz IEEE 802.15.4 PHY rate of 250 kbit/s. The six added bytes
represent the preamble, SFD and PHY header. Percentages are airtime divided
by the selected wall-clock window.

Each captured packet is counted once for its network. Device airtime is
attributed to the source endpoint only; unresolved sources are shown in a
separate group rather than being attributed to the destination. The estimate
does not measure energy detection or true CCA busy time and omits unobserved
frames, CSMA backoff, interference, and radio activity outside the capture.
It should therefore be interpreted as **observed-frame airtime**, not a
complete physical channel-busy measurement. Only packets with a decoded
positive frame length and timestamps inside the rolling window are included.


## Zigbee decryption keys (per network)

TShark can decrypt secured Zigbee payloads when the appropriate keys are
available. This project accepts keys in a **local JSON file**, grouped by
Extended PAN ID (EPID). It supports multiple NWK keys (for rotations) and
optional APS/link keys per network.

Create your private key file:

```bash
cp config/zigbee_keys.example.json config/zigbee_keys.json
chmod 600 config/zigbee_keys.json
$EDITOR config/zigbee_keys.json
```

The file structure is:

```json
{
  "version": 1,
  "networks": [
    {
      "name": "Home",
      "epid": "00124b0000000001",
      "network_keys": [
        { "label": "Current NWK key", "key": "00112233445566778899aabbccddeeff" }
      ],
      "link_keys": [
        { "label": "Trust Center link key", "key": "ffeeddccbbaa99887766554433221100" }
      ]
    }
  ]
}
```

Replace the example values with your own 16-byte keys (32 hexadecimal digits).
Colons or dashes between bytes are accepted. Do not send keys to ChatGPT or
commit `config/zigbee_keys.json` to version control.

Start capture as usual; the default key-file path is used automatically:

```bash
python3 backend/capture.py --channel 11 \
  --device-map data/zigbee_devices.tsv \
  --database data/zigbee_monitor.sqlite3 \
  --events-file data/events/session.jsonl
```

Or choose another key file with `--keys-file /path/to/keys.json`. TShark reads
the keys from a temporary, private Wireshark configuration directory created
for that capture session. The monitor does not put configured key values into
command-line arguments, normalized database rows or API/dashboard data. Full
diagnostic EK output and PCAP files may contain sensitive material; see below.
The temporary configuration is removed when capture stops. The user's normal
Wireshark configuration and saved keys are not modified.

**Important key-scope detail:** the JSON file associates each key with an
EPID for safe administration and readable labels. Wireshark's Zigbee
pre-configured-key table itself is a candidate key ring, not an EPID-to-key
ACL: the dissector tries configured candidates against secured frames and
accepts a key only when authentication/decryption succeeds. Ordinary Zigbee
data packets do not carry the EPID, so the monitor cannot enforce a strict
EPID-to-key binding on each individual frame. Keep keys limited to networks
you own or are authorized to inspect.

NWK keys decrypt NWK-secured traffic. APS-secured exchanges can additionally
require the relevant link key(s), such as the Trust Center link key. The exact
set depends on the network's security configuration and whether the capture
contains the key-transport/join exchange. Wireshark documents adding both NWK
and link keys in its Zigbee preferences; see the
[Zigbee2MQTT sniffing guide](https://www.zigbee2mqtt.io/advanced/zigbee/04_sniff_zigbee_traffic.html)
and [Wireshark TShark manual](https://www.wireshark.org/docs/man-pages/tshark).

When decryption succeeds, TShark can dissect more of the NWK/APS/ZCL payload.
The existing analyzer stores the NWK frame type and APS/ZCL cluster fields
when the dissector exposes them. It does not retroactively decrypt packets
already stored in SQLite: restart capture with keys enabled and use a new
capture session to collect decoded protocol details.


## Per-device Zigbee message analysis

The new full-width **Device message details** panel uses the same canonical
EPID/PAN/NWK `device_key` as the existing device table. Select an observed
network-scoped device or click its name in **Most active devices**. Message
statistics refresh every five seconds using SQLite rather than the browser's
small recent-packet sample. Select 60 seconds, 5 minutes (default), 15 minutes,
an hour or the entire latest capture session, and filter by direction or
message/cluster. The panel includes message counts, cluster activity, a
frames-per-second chart, security/decryption evidence and estimated outgoing
airtime. Recent packets display the decoded type, cluster and attribute IDs.

### Classification

Every newly captured frame has one primary classification using the deepest
available protocol layer. Examples:

| Layer | Examples |
| --- | --- |
| MAC | Beacon, ACK, Data Request |
| NWK | Data, Route Request/Reply, Link Status, Rejoin |
| APS | Data, ACK, Transport Key, Update Device |
| ZDP | Device Announcement, address/descriptor requests and responses |
| ZCL | Report Attributes, Read/Write Attributes, Configure Reporting, Default Response, On/Off, level/color commands |

Unknown or vendor-specific command IDs are shown numerically instead of being
assigned an unreliable friendly name. ZCL global commands and cluster-specific
commands are distinguished; the APS cluster is used when available. Generic
ZCL attribute IDs are stored when exposed, not their values. Field mappings are
based on Wireshark's display filter reference:
[NWK](https://www.wireshark.org/docs/dfref/z/zbee_nwk.html),
[APS](https://www.wireshark.org/docs/dfref/z/zbee_aps.html),
[ZCL](https://www.wireshark.org/docs/dfref/z/zbee_zcl.html) and
[ZDP](https://www.wireshark.org/docs/dfref/z/zbee_zdp.html).
Wireshark versions and vendor dissectors can expose different fields; if a
command is not available, the nearest decoded layer is still counted.

### Interpreting counters

- Outgoing/incoming are source/destination endpoint appearances. They do not
  prove packet delivery, deduplicate application transactions or imply that a
  router's physical MAC transmitter is the logical NWK origin. Broadcasts,
  unresolved sources and ambiguous networks cannot be assigned a device key.
- The security chart uses TShark's explicit security/decryption markers.
  `decryption_observed` means decryption evidence was present, not that every
  protected layer was successfully decoded. `partially_decrypted` means a
  decryption marker and a remaining encrypted payload were both observed.
  `encrypted` indicates an explicit encrypted-payload marker;
  `secured_unknown` means a security flag was set but its outcome was not
  exposed. `no_security_flag` means decoded headers reported no security flag;
  missing fields are `unknown`. Merely loading a key or seeing a NWK/APS header
  does not prove successful decryption. Older rows have `not_recorded` status.
- Estimated outgoing airtime uses `(frame_length + 6) * 0.032 ms` for each
  source appearance with a valid length. This is the same frame-duration
  assumption used in channel airtime. The NWK source may be the originator of a
  forwarded message rather than the actual transmitting radio; thus this view
  is **logical-source attributed airtime**. Incoming frames do not add outgoing
  airtime. Missing lengths are excluded; N/A indicates no measurable outgoing
  frame lengths. The primary channel metric remains unchanged.
- Statistics are scoped to the latest capture session and the selected time
  range; after capture stops the range ends at the recorded stop time. Prior
  sessions remain in SQLite. Analyzed endpoints includes fallback classifications
  (e.g. encrypted NWK data and undecoded frames).

### Upgrade and verify

Stop the capture supervisor and API before extracting the new ZIP over your
project. Back up `data/`, `config/zigbee_keys.json` and the exported device map;
never upload the real key file. The ZIP contains only the example key config.
Restart capture first so the SQLite migration adds the nullable fields
`message_layer`, `message_type`, `cluster_id`, `cluster_name`, `command_id`,
`attribute_ids` and `security_state`. Existing rows and sessions are preserved;
old rows are not retroactively decrypted or classified. There is no need to
regenerate the device map, keys or database.

Then start the API and frontend as usual. In the new device panel select a known
sensor or plug and generate recognizable traffic. For example, an On/Off plug
should show a cluster-specific `ZCL: On` or `ZCL: Off` when the corresponding
command ID and direction are available. A reporting sensor may show `ZCL:
Report Attributes` with the appropriate cluster. If traffic remains opaque,
check the saved PCAP locally with the same keys in Wireshark.

The API exposes:

```text
GET /api/device-messages?device_key=00124b0000000001:1a62:1234&window_seconds=300
```

Use the actual device key from `/api/devices`. `window_seconds=0` selects the
entire latest session; values up to 86400 select a rolling interval. The response
includes source/destination counts, message categories, cluster/security
breakdowns and time buckets. `/api/packets` and WebSocket packet/snapshot
payloads include the new message fields. The endpoint is read-only and the
capture supervisor remains the only owner of the sniffer.

### Decrypted-data privacy

Full TShark EK JSON can reveal cryptographic keys (including keys carried in
key-transport commands), key labels and private application data. As a privacy
improvement in this release, `--events-file` and `--print-events` now emit only
normalized metadata by default; optional diagnostic raw EK is **not** included
in SQLite, API or dashboard responses. The raw PCAP is still preserved as
before. For explicit private debugging, use:

```bash
python3 backend/capture.py --channel 11 \
  --events-file data/events/local-sensitive-debug.jsonl \
  --include-sensitive-ek
```

The events file is opened with owner-only permissions (0600); full EK will
be written only to that file, not to stdout. This option is sensitive even
without an explicit keys file because TShark may use its own key preferences.
Do not share raw diagnostic JSONL, key files or unreviewed PCAPs. Previously
created JSONL files may already contain decrypted keys or payload data and are
not rewritten by this update. Keep the API bound to localhost; it is not an
authenticated remote monitoring service.

### Tests

```bash
pip install -r requirements-test.txt
python3 -m unittest discover -s tests -v
cd frontend
npm ci
npm run build
```

The tests cover nested EK field mappings, ZCL global vs. cluster-specific
commands (including ID 0), security evidence, network-scoped aggregation,
rolling windows, database migration, API endpoints and WebSocket snapshots.

## Device communication graph

The full-width **Device communication graph** panel visualizes observed
source-to-destination frame exchanges for the latest capture session. It uses
the existing SQLite database and FastAPI server; no additional sniffer,
capture pipeline, key configuration or server process is required.

- Nodes represent network-scoped devices, with their exported friendly names
  where available. Devices with the same short address on different EPIDs
  remain separate. Coordinators are placed at the center of their respective
  network groups; colors distinguish networks. Unknown devices within a
  uniquely resolved network can appear as address-labelled endpoints.
- Arrows represent directed connections; the two directions of a conversation
  are aggregated independently. Thicker arrows indicate more observed frames.
  Edge labels show the count and most frequent message type by default; switch
  to counts-only or hidden labels for crowded graphs.
- Click an arrow or a connection in the table to inspect its exact packet
  count, message-type and cluster breakdown, NWK/MAC-only split and last-seen
  time. Use Source details or Destination details to jump to the existing
  per-device analysis panel.
- Click a node (or choose it in the focus selector) to show its incoming and
  outgoing connections. Filter by network, message type, minimum frames per
  link or broadcast inclusion. Scroll to zoom, drag to pan, and use Reset view
  to restore the initial graph layout.
- The default time window is five minutes and the graph shows at most the 30
  busiest matching directed links. The limit can be adjusted to 15, 30, 60 or
  100. The time selector includes 60 seconds, 15 minutes, one hour and the
  entire latest session. Visible and matching frame/link totals distinguish
  the displayed subset from the selected traffic. The view refreshes every
  five seconds and freezes at the session's recorded end time after capture
  stops.

### What the graph measures

Each eligible frame contributes exactly once to a directed pair. When both NWK
addresses are available, the graph uses logical NWK source and destination;
otherwise it uses both MAC short endpoints for MAC-only frames. Forwarded or
retried frames may be counted multiple times if observed multiple times.
These are **observed communications**, not the physical Zigbee routing topology,
confirmed deliveries or counts of unique application transactions.

Broadcast destinations are separate diamond-shaped group nodes within their
network, rather than fabricated links to each possible recipient. Frames with
missing endpoints (including address-less ACKs), mixed addressing layers,
reserved addresses, self-addressed pairs, foreign networks or ambiguous EPID/PAN
attribution are not assigned to device connections. Explicitly incorrect FCS
frames are excluded and counted separately. The panel displays the number of
unassigned frames so the graph's coverage is visible. An unavailable FCS status
is not treated as an explicit failure. Message types come from the existing
analyzer and successful TShark decoding; historical frames without command
metadata are retained as **Not classified (older capture)**.

### API

```text
GET /api/communication?window_seconds=300&max_links=30
```

Optional query parameters:

| Parameter | Meaning |
| --- | --- |
| `window_seconds` | Rolling window in seconds (0 = entire latest session; up to 86400) |
| `network_id` | EPID and PAN in lower-case hex, e.g. `00124b0000000001:1a62` |
| `focus` | Network-scoped endpoint ID returned in `device_options` |
| `message_type` | Exact primary message type, e.g. `ZCL: Report Attributes` |
| `include_broadcasts` | Include broadcast groups (default true) |
| `min_packets` | Minimum frames per visible link (default 1) |
| `max_links` | Maximum number of visible directed links (default 30; up to 100) |

The response includes the nodes, directed links, per-link message/cluster
counts, filter options, window bounds and total/attributed/unassigned/bad-FCS
frame counts. Filters are applied before ranking links. All queries are
read-only and expose normalized metadata, not raw decrypted payloads or keys.

### Upgrade and verify

Back up your existing project, especially `data/`, the exported device map
and `config/zigbee_keys.json`. Extract the new ZIP over the existing project
without removing these local files. The archive has no real keys or captures.
Restart the API and frontend using your existing configuration; the graph
works with the existing database of the device-message release. No new packet
columns are required. The updated capture supervisor creates an optional
session/timestamp lookup index on its next startup, so a capture restart is
recommended when convenient, not required for the graph itself.

Open the dashboard and choose one network or a known device. Generate some
normal sensor or switch traffic, select the appropriate arrow or row, and
compare its command counts with the packet/device details. If the panel reports
a 404 on `/api/communication`, ensure you restarted the updated API rather
than an older process. The graph is designed to work with the same decrypted
network traffic as the message detail panel; verify its classifications on
your own capture if the local Wireshark version exposes different fields.

Tests include forward/reverse directions, cross-layer aggregation without
double counting, same-address devices on different networks, unknown devices,
broadcasts, incorrect FCS, filters and ranking, historical time windows and
the FastAPI route.

## Zigbee routing topology (passive mesh view)

The **Zigbee routing topology** panel is independent of the existing logical
Device communication graph. A logical NWK exchange from a sensor to the
coordinator may travel through several routers: the radio-hop view instead
uses each captured frame's immediate IEEE 802.15.4 short source and destination
addresses. For example, observing sensor → router and router → coordinator
creates those two actual addressed transmissions, never a fabricated direct
sensor-to-coordinator hop.

The panel combines three distinct kinds of evidence:

- **Observed MAC hop (solid link):** a captured unicast frame with distinct
  short MAC addresses in a uniquely resolved EPID/PAN. Each frame contributes
  once, with separate A → B and B → A counts. If the transmitting MAC address
  differs from the original NWK source, the frame is counted as a forwarding
  observation; a differing MAC/NWK destination indicates a next-hop
  transmission. These observations do not prove reception or delivery.
- **Reported neighbor (dashed if not observed):** a router's decoded NWK Link
  Status command provides neighbor addresses and incoming/outgoing costs. The
  inspector shows the most recent report from each endpoint in the selected
  time window, plus counts and timestamps. A cost of 0 means unknown; costs
  1–7 are reported Zigbee link costs, not RSSI or LQI. A single report does
  not imply a currently usable bidirectional link. Repeated fields are
  retained and only lists whose count, addresses and costs agree are used.
- **Source Route and Route Record evidence:** the table lists decoded NWK
  source-route headers (relays in source-to-destination order), and Route
  Record prefixes (relays in recorded order, plus the immediate receiver if
  supported by that captured frame). A record showing the final addressed
  hop is still not proof of delivery. These paths are kept separate from the
  topology links; a listed relay does not create an invented observed hop.
  Frame counts may include retries and forwarded copies of the same route.
  Route Request/Reply messages are still classified in the existing message
  panel; they do not automatically establish a link or a complete route.

Different networks are color-coded. The current release uses device-type
shapes as described in the section below. An unknown role is not an inferred
end-device role. Device labels for the new capture
session are resolved against a snapshot of the exported map when the
supervisor starts, including routers that only appear as MAC addresses or
in neighbor reports. Older sessions use the names already stored in their
packet rows and may show address-only names.

Choose a network, focus endpoint, time window (15 minutes by default),
observed/reported/both link evidence, and maximum link count (100 by default,
up to 200). Click links or table entries for directional packet counts,
forwarding counts, MAC data requests, router-reported costs and last seen
times. Zoom, pan, or reset the view. A connected-component/ring arrangement
is purely a visualization; it is **not** geographic position, routing
distance or a routing table. The route evidence table follows the time,
network and endpoint filters independently of the link evidence filter.
It shows the 50 newest distinct path records.

### Scope and limitations

A single passive sniffer cannot see every transmitter or recover all
internal routing/neighbor tables. Silence does not mean a device is absent.
A broadcast is not a link to all devices. Address-less ACKs, broadcast MAC
destinations, explicitly incorrect FCS, malformed/truncated frames,
cross-PAN and unresolved/ambiguous networks are excluded from unicast-hop
attribution. Source and destination MAC addresses must both be available;
extended-address-only frames are not mapped by guesswork. Frames with no FCS
status are not treated as explicit failures. Neighbor reports can still
provide evidence from broadcast frames.

Older records lack separate MAC PAN fields. Their existing unique PAN/EPID
attribution is used for MAC-only topology reconstruction, with a legacy
coverage notice. New captures reject explicit cross-PAN addresses. No
absolute EPID guarantee exists when an unconfigured network reuses an
otherwise uniquely mapped PAN ID on the same channel.

The displayed mean LQI, when supplied by the sniffer, is the quality of
reception **at the sniffer** (for valid 0–255 samples); the routers' own
reported link costs are distinct. Indirect links or entire routes cannot
be claimed from the NWK origin/destination alone. Actual advertised paths
and the current internal forwarding tables may differ.

Relevant field definitions: [Wireshark Zigbee NWK display filter
reference](https://www.wireshark.org/docs/dfref/z/zbee_nwk.html).
Source route ordering and route record semantics follow the
[Zigbee specification](https://csa-iot.org/wp-content/uploads/2023/04/05-3474-23-csg-zigbee-specification-compressed.pdf),
sections 3.3.1.8, 3.4.5.3 and 3.6.4.

### API and upgrade

```text
GET /api/topology?window_seconds=900&evidence=all&max_links=100
```

- `window_seconds`: 0 = entire latest capture session, otherwise up to 86400.
- `network_id`: exact EPID:PAN scope (e.g. `00124b0000000001:1a62`).
- `focus`: exact network-scoped endpoint ID as returned by the endpoint.
- `evidence`: `all`, `observed` or `reported`.
- `max_links`: 1–200. The response includes total/matching/visible counts,
  nodes, links with directional counts and neighbor reports, path records and
  filter options. The panel refreshes every ten seconds and a stopped
  session's time window ends at its recorded stop time.

Back up `data/`, `config/zigbee_keys.json` and your exported map. Stop
capture and the API, extract this release over the project, then restart
the supervisor, API and frontend. Restarting the capture supervisor creates
the nullable `src_pan_id`, `dst_pan_id` and `topology_metadata` columns
and captures the device-map snapshot in `topology_device_names`. Existing
rows and capture sessions are preserved. No re-export or key changes are
needed. The API can read older databases before that migration, but the
new decoded routing reports are only available for newly captured frames.
Only normalized routing addresses and costs are stored, not raw decrypted
payloads or keys. No extra sniffer, active Zigbee requests or privileges
are required.

For verification, let the capture run long enough for periodic Link Status
messages and device traffic, select a coordinator and inspect a router. In
Wireshark, compare the `wpan.src16` / `wpan.dst16` fields with
`zbee_nwk.src` / `zbee_nwk.dst`. Filter for `zbee_nwk.cmd.id == 0x08`
to inspect Link Status entries and for `zbee_nwk.relay.count` to inspect
source-route headers. A missing report may be due to capture coverage,
encryption or dissector output rather than the absence of a router.
The tests exercise the topology endpoint, network isolation, forwarding
observations, reported-only links, routing list ordering, invalid frames
and existing database compatibility.

### Git exclusions

The project ignores `.venv/`, `__pycache__/`, `data/`, and
`node_modules/` at every directory depth, plus Python bytecode, frontend
build output, TypeScript build metadata and the private key config.
Git ignore rules do not untrack files that were already committed. If needed,
remove previously tracked generated files from the index with
`git rm -r --cached -- <path>` (first inspect `git status` and replace
`<path>` with the exact generated directory). This leaves local files
intact. Never commit the network key or capture files.

## Device types and link quality in the routing topology

The routing view now separates the logical **device type** from the evidence
that the device forwarded a frame. Node shapes represent:

| Shape | Device type |
| --- | --- |
| Rounded square | Coordinator |
| Diamond | Router |
| Filled circle | End device |
| Open circle | Unknown type |

Node fill colors still distinguish EPID/PAN networks. The legend counts the
visible devices by type. Hover a node or inspect a link to see its type and
evidence. The coordinator is identified by the network-scoped NWK address
0x0000; a nonzero device is classified using explicit map/descriptor/neighbor
information or observed forwarding / Link Status transmission. Merely sending
or receiving packets, being battery-powered, or not forwarding observed
frames does **not** make a device an end device. If sources disagree, the
node is marked with a warning outline and its competing evidence is listed
(the structural coordinator address remains identified). Unknown or conflicting
nonzero addresses are not silently classified. Passive typing evidence is
scoped to the current session and time window; map types remain available
throughout that session.

### Load the device types from ioBroker

The updated `exporter/export_zigbee_epid.py` retains the existing four-column
name map and generates an optional companion file automatically. For an
existing name map, prefer `--types-only` to preserve your customized names
and avoid any change to the installed Lua plugin.

From the project directory (replace the database paths and network labels
with your actual ioBroker paths, just as in your existing exporter command):

```bash
python3 exporter/export_zigbee_epid.py \
  --network zigbee.0 /path/to/zigbee.0/shepherd.db /path/to/zigbee.0/nvbackup.json \
  --network zigbee.2 /path/to/zigbee.2/shepherd.db /path/to/zigbee.2/nvbackup.json \
  --output data/zigbee_devices.tsv --types-only
```

This leaves `data/zigbee_devices.tsv` unchanged and creates
`data/zigbee_devices.tsv.types.tsv` with four tab-separated columns, no header:

```text
00124b0000000001	1a62	0000	coordinator
00124b0000000001	1a62	2222	router
00124b0000000001	1a62	1111	end_device
```

The example identifiers are placeholders. The exporter reads the explicit
`type` (Coordinator, Router, EndDevice) from the corresponding shepherd.db
records, not from model names, addresses, battery status or guesses.
Without `--types-only`, it writes the regular names TSV **and** the type
sidecar. The existing `--install` workflow remains available for regular
exports. The original EPID-aware Lua resolver is included unchanged under
`exporter/zigbee_names_epid.lua`; you do not need to reinstall it for this
dashboard feature.

The monitor automatically loads the companion file beside whichever
`--device-map` path you use. Types must match an EPID/PAN/NWK entry in the
name map; stale sidecar-only entries do not add a device or network. Type
conflicts are retained. The capture supervisor snapshots the types in the
`topology_device_types` SQLite table at session startup, so old sessions
are not silently relabeled using today's addresses. If the sidecar is
absent, the capture still works and uses passive evidence. If present,
malformed rows produce a filename/line-number validation error instead of
quietly applying incorrect types.

### Link quality

The new **Link colors** selector contains five modes:

| Mode | Graph metric | Meaning |
| --- | --- | --- |
| Auto: reported LQI / cost (default) | Neighbor LQI if reported, otherwise Link Status cost | Inter-device evidence, units clearly labeled |
| Reported link cost | Directional router-reported 1–7 cost | Lower is better; 0 is unknown |
| Reported neighbor LQI | Receive LQI from a device's ZDP Mgmt_Lqi response, 0–255 | Higher is better |
| Sniffer LQI (capture only) | Mean valid LQI from captured MAC frames | Reception at the sniffer, not inter-device quality |
| Network colors | Network color instead of quality | Original style |

For reported quality, edge color and label use the worst of the available
directional values (maximum cost or minimum LQI); an asterisk indicates
that only one direction has a measurement. The inspector and link table
show A→B and B→A separately. Receiver incoming cost is preferred for a
direction, with sender outgoing cost as the fallback; report timestamps and
raw incoming/outgoing costs are kept in the inspector. Neighbor LQI comes
only from the receiving router/device's own neighbor-table response.
The LQI in a report sent by B about A corresponds to A→B, not B→A.
LQI 0 is a valid lowest measurement, while Link Status cost 0 signifies
unknown. Unknown values appear gray and are not assumed to be zero or poor.
The sniffer LQI is never silently used as a fallback for inter-device quality.

The green/amber/red palette uses configurable-in-code visualization bands:
costs 1–2 / 3–4 / 5–7 and LQI 170–255 / 85–169 / 0–84. They are illustrative
bins, not guaranteed reliability or protocol-defined good/bad thresholds.
Packet count still controls thickness and is present in edge labels;
solid/dashed still identifies observed vs reported-only links.

Decoded successful ZDP Node Descriptor responses (0x8002) and Mgmt_Lqi
responses (0x8031) now supply additional role and neighbor information. The
parser validates counts and field arrays; each neighbor must carry a
matching extended PAN ID before the report is attributed to the network.
A forwarded ZDP response belongs to its logical NWK origin, not the
intermediate MAC transmitter. A reported neighbor entry does not prove a
currently usable connection. No active requests are sent by this monitor;
if the controller never queries neighbor tables, true neighbor LQI may be
unavailable. The preserved Link Status reports from the previous release
already provide link costs in earlier captures. Wireshark's
[ZDP field reference](https://www.wireshark.org/docs/dfref/z/zbee_zdp.html)
and [NWK field reference](https://www.wireshark.org/docs/dfref/z/zbee_nwk.html)
document the available dissector fields.

### Upgrade and verification

1. Back up your existing project data, exported map and keys. Extract this
   release over the project. The archive contains neither keys nor real captures.
2. Run the exporter above (optional but recommended for accurate device types).
3. Restart the capture supervisor, FastAPI service and frontend. SQLite creates
   the new type snapshot table automatically; no existing data is deleted.
   Older sessions still work with inferred routing evidence and recorded costs,
   but the additional decoded ZDP metadata and snapshot types appear for new
   capture sessions only.
4. In the topology panel, choose a network and click an edge. Compare both
   directional costs and LQI measurements. To verify passive neighbor-table
   data in Wireshark, inspect successful Zigbee ZDP Mgmt_Lqi responses
   (`zbee_aps.cluster == 0x8031`) and their `zbee_zdp.table_entry_type`,
   `zbee_zdp.addr`, `zbee_zdp.extended_pan` and `zbee_zdp.lqi` fields.
   Unknown values are normal if the relevant reports are not observed.

The existing `GET /api/topology` response is extended with `device_type`,
`type_conflict` and `type_evidence` for each node, plus `lqi_reports` and
`link_quality.cost` / `link_quality.neighbor_lqi` for each link. Each
direction stores the value, reporting endpoint, source and report timestamp.
The original role field and observed hop/packet counters remain unchanged.

## Separate coordinator topologies, quality and type filters, ioBroker names

The topology panel now defaults to **Separate coordinators**: every resolved
EPID/PAN network gets its own graph, counts and independent zoom/pan. Use
**Network** to select just one coordinator, or **Display → Combined topology**
to return to the previous shared graph. Configured, unambiguously resolved
coordinators from the session's device-map snapshot can appear even before any
usable hop or report has been captured. An empty panel does not imply that
a network is offline. No cross-network edges are created.

Filters can be combined with the time window, network, focus and evidence:

- **Device type**: coordinator, router, end device, unknown/conflicting, or all.
  The default **Include connected peers** keeps links where at least one endpoint
  matches; e.g., selecting end devices still shows the routers they connect to.
  **Both endpoints match** requires both endpoints to have the selected type.
- **Link colors** chooses the measurement used both for coloring and filtering:
  Auto uses reported neighbor LQI if available, otherwise reported link cost.
  Explicit modes select cost, neighbor LQI or sniffer LQI. The latter is reception
  at the sniffer only, not a device-to-device quality measurement.
- **Link quality filter** retains good, moderate, poor or unknown measurements
  (or all). The same bands used for edge colors are evaluated server-side.

| Band | Reported link cost | LQI (reported or sniffer) |
| --- | --- | --- |
| Good | 1–2 | 170–255 |
| Moderate | 3–4 | 85–169 |
| Poor | 5–7 | 0–84 |
| Unknown | No usable cost | No LQI sample/report |

For reported metrics the worst available direction is used; `*` still marks
one-direction coverage. Cost zero means unknown; LQI zero is a valid low value.
These are display thresholds, not standardized reliability grades. Network
colors disable the quality filter in the UI. The filters run before the link
limit; in separate mode that limit applies **per network**, in combined mode
across networks. Counts in the graph cards reflect matching and shown links.
The overall observed/reported hop counters still describe the selected time
window. Advertised routes remain a separate table: they follow the network,
focus and type selection, not the link-quality band (a route's quality cannot
be deduced from individual observed or reported links).

### Export names assigned in ioBroker, alongside hardware model names

`shepherd.db` supplies the IEEE/NWK address, manufacturer, model and device type.
The assigned object name in ioBroker is usually stored separately as
`common.name` on the device object `zigbee.N.<IEEE address>`. Export using a
local, consistent snapshot of ioBroker's object database, typically
`/opt/iobroker/iobroker-data/objects.jsonl` (or an older `objects.json` JSON
object database/export, depending on storage configuration). If the objects
database is not file-based, obtain a JSON object export instead. You do not need
to provide the state database. Keep the original object database private; it
can contain unrelated configuration and credentials.

Stop the local capture supervisor before regenerating its device map and keep
a backup of your current name TSV, particularly if it contains manual edits.

```bash
python3 exporter/export_zigbee_epid.py \
  --network zigbee.0 /path/to/zigbee.0/shepherd.db /path/to/zigbee.0/nvbackup.json \
  --network zigbee.2 /path/to/zigbee.2/shepherd.db /path/to/zigbee.2/nvbackup.json \
  --objects /path/to/objects.jsonl \
  --output data/zigbee_devices.tsv
```

With `--objects`, a device can be labeled
`Wohnzimmer Sensor — Aqara lumi.sensor [zigbee.0]` (example).
Add `--name-language en` for English localized names; the default is German,
then English, then another available translation. The join uses the adapter
instance **and IEEE address**, not NWK; names from different coordinator
instances are never merged just because their NWK or IEEE addresses match.
If you use custom network labels, e.g. `--network Home ...`, add
`--instance Home zigbee.0` so the label can be resolved to the object namespace.
The exporter prints a matched-name count for each network. Missing names fall
back to the existing custom/friendly/model/IEEE name; distinct model information
is retained when available. `CUSTOM_NAMES` overrides are preserved as additional
labels. JSONL updates are replayed in order and deleted objects do not supply
stale names.

Do **not** use `--types-only` for this name refresh: it intentionally leaves the
existing name map unchanged. Without `--objects`, the old export behavior
remains available. The four TSV columns and `.types.tsv` sidecar remain
compatible with the analyzer and the existing Wireshark Lua plugin; optionally
use `--install` as before to update the personal Wireshark plugin map.
Only device labels are exported, not raw object records or native settings.
The graph shows name and model on separate lines when both exist; hover over
a node or consult the table/inspector for its full label.

Restart capture with the same `--device-map`, database, keys and other capture
arguments as before, then restart the updated API and frontend. Existing
sessions retain their historical name/type snapshots; they are not rewritten.
There is no need to delete the database or change the Zigbee keys.

### Extended topology API

```text
GET /api/topology?window_seconds=900&per_network=true&device_types=end_device&device_match=any&quality_mode=auto&quality_band=poor
```

Optional query arguments: `per_network` (default false for existing clients),
`device_types` (comma-separated coordinator/router/end_device/unknown, omitted
for all), `device_match` (any/both), `quality_mode`
(auto/cost/neighbor_lqi/sniffer_lqi/network), `quality_band`
(all/good/moderate/poor/unknown). The API uses automatic quality assessment
for the network color mode; the UI disables filtering in that mode.
Each link includes `quality_assessment` (metric, value, band, partial).
Each network includes matching_links, shown_links, shown_frames and
visible_endpoints; the response echoes its filters.

Synthetic tests cover isolated networks, limits, filtering before limiting,
unknown/zero LQI, localized names and JSONL rename/delete records. These
examples do not establish that any particular capture contains full routing
evidence or that every installation uses the same object storage format.

## Per-device link-quality and routing history

The **Device link & routing history** panel uses the packets and normalized
routing metadata already stored in SQLite. It is read-only and sends no
requests to Zigbee devices. No change to the export, capture configuration,
decryption keys or database schema is needed.

- Select **Latest capture** (refreshes every 15 seconds), or an individual
  stored capture session. Stopped sessions are anchored at their ending time.
  Select a network-scoped device, then a time range from 15 minutes to the
  entire session. Devices from the saved map and logical/MAC endpoints
  observed in that session are offered; report-only nodes can also be opened
  directly from the live topology inspector. The inspector's **Device A/B
  link history** buttons preselect the device and other endpoint.
- **Radio peer activity** displays incoming plus outgoing addressed MAC
  frames over time for up to eight busiest peers, with separate totals and
  a peer selector. The chart excludes report-only links without observed
  frames; their quality data can still be selected.
- **LQI over time** and **Reported link cost over time** display measurements
  by direction for the selected peer, with pan/zoom and latest reported
  measurement summaries. Solid LQI lines are reported by neighbor devices;
  dashed LQI lines are mean sniffer readings for addressed MAC transmissions.
  Reported link cost uses 1–7 (lower is better). These two kinds of LQI
  must not be interpreted interchangeably.
- **Routing changes** shows change counts by type, stacked per time bucket,
  and a timestamped before/after timeline. A separate disclosure lists
  decoded Route Record observations, including partial prefixes.

### How measurements and change detection work

The query uses one read-only SQLite snapshot of the chosen session,
EPID/PAN and time window. It excludes explicitly bad-FCS, malformed,
truncated and conflicting-PAN packets and excludes reserved/broadcast
addresses from unicast links. The time series uses automatically sized,
epoch-aligned buckets (roughly at most 300) to bound chart density and keep
live bucket positions stable. The first and last bucket can be partial.
Reported quality is derived from the last report **per reporting device in
each bucket**; if a receiver's incoming cost is unavailable in that bucket,
the sender's outgoing cost is used. Neighbor LQI is the receiver's reported
measurement. Sniffer LQI is averaged over observed valid LQI samples in the
bucket by direction. Missing measurements remain null/gaps; cost 0 means
unknown, LQI 0 is valid. Nothing is carried forward or interpolated over
time with no measurement.

An observed routing transition is a change between consecutive observations
within a single logical source/destination pair in the selected network,
session and window:

| Evidence | Compared observation |
| --- | --- |
| Outgoing next hop | Selected device is both logical source and MAC transmitter; physical destination changes. |
| Incoming last hop | Selected device is both logical destination and MAC receiver; physical transmitter changes. |
| Forwarded next hop | Selected device is the MAC transmitter forwarding another logical source's traffic; physical destination changes. |
| Advertised source route | Selected device is a logical endpoint; decoded full source-route relay sequence changes for that logical pair. |

The first observation of each flow is a baseline, not a change. Different
destinations are tracked independently. Repeated observations of the same
hop/path are not changes. Alternation between valid routes can create several
transitions; these are not necessarily route failures, routing-table updates,
or end-device parent changes. Source routes are advertised paths, not a
guarantee that all hops occurred. Route Record prefixes may naturally grow
as a frame travels and are not counted as route changes. Silence or a missing
report is not interpreted as a disappearing link. Nothing proves delivery or
reconstructs the complete mesh from a single passive sniffer.

The latest 400 transition events and 100 Route Record observations are returned;
change totals and bucket counts cover the full selected window. The peer
catalog includes every observed/reported peer and the API returns detailed
series for the busiest peers plus an explicitly selected peer. Captures are
never combined across sessions, because a short address may be reassigned.
Historical names come from that session's device-map snapshot or names recorded
on its packets, never from the currently exported TSV. Earlier captures may
support only MAC observations and sniffer LQI, without decoded report/path
metadata. The UI discloses this limitation.

### Device history API

```text
GET /api/history/sessions
GET /api/history/devices?session_id=1
GET /api/device-history?device_key=00124b0000000001:1a62:1111&session_id=1&window_seconds=3600
GET /api/device-history?device_key=00124b0000000001:1a62:1111&window_seconds=0&peer_address=8738
```

Device keys use the existing lowercase hexadecimal EPID:PAN:NWK format.
Omitting session_id selects the latest capture; window_seconds=0 selects its
entire duration. peer_address is the decimal numeric short address of the
other endpoint, restricted to unicast addresses (0 is valid).
max_peers defaults to 12 and is bounded to 30. The response includes the
session and exact window, bucket timestamps/width, peer counts, sparse series,
report sources, observed change counts, per-bucket transitions, before/after
events, Route Records and historical device names. Invalid and broadcast
device keys are rejected; an explicitly requested nonexistent session returns
404. Existing API endpoints are unchanged.

Restart the FastAPI service and frontend after copying the updated code.
The capture supervisor need not be restarted for this feature if it is
already running a release that records the routing metadata. Preserve the
SQLite database. The API reads stored history rather than generating a new
capture or rebuilding previous sessions.

## Network health overview

The dashboard now has a **Network health overview** near the top. Choose the
latest capture or a historical session, time window (15 minutes, hour, six
hours, 24 hours, entire session), coordinator and reported-quality metric.
Live results refresh every 15 seconds. The summary cards and coordinator
cards filter the device diagnostics table, where you can also search by
device or address, sort by quality/change/repeat rate/count, and page results.

The overview combines three independent evidence categories; devices can
have several flags. The default thresholds are deliberately configurable:
these are operational investigation thresholds, not standardized Zigbee
reliability grades.

| Evidence | Default alert threshold |
| --- | --- |
| Poor reported link | At least one peer with reported neighbor LQI 0–84, or reported cost 5–7 in the selected metric |
| Frequent routing changes | At least 3 observed hop transitions **or** 3 advertised source-route transitions in the selected window |
| Elevated suspected MAC retransmissions | At least 10% suspected repeats among at least 20 eligible captured transmissions |

Auto chooses reported neighbor LQI where available for a peer pair, otherwise
reported link cost, exactly as the topology graph. Both endpoints of a poor
pair are shown as involved; the monitor does not claim either endpoint caused
the problem. The displayed worst peer is chosen by quality band first, then
by metric (neighbor LQI before cost), then by value within that metric.
The asterisk indicates one reported direction only. Mean outgoing sniffer LQI
is shown separately as capture reception, never used to flag a poor
inter-device link.

Routing changes use the same flow-specific rules as the per-device history:
a new observed next hop, last hop, forwarded next hop, or advertised source
route compared with the previous observation of the same logical
source/destination pair. Initial observations and Route Record prefixes are
not changes. Hop transitions and advertised-route transitions are kept
separate because two observations could describe the same underlying change.
Changes count within the selected window; choose a different threshold if a
longer window is selected. They do not prove a routing-table update, parent
change, or failure.

### Passive MAC retransmission estimate

The previous database did not retain the MAC sequence number, frame type,
ACK-request flag or FCS value. The updated capture normalizer and SQLite
writer store four new nullable columns:

`mac_seq`, `mac_frame_type`, `mac_ack_request`, `mac_fcs`.

The last is a width-tagged 16- or 32-bit checksum fingerprint and is stored
only if TShark explicitly indicates that FCS is valid. These are small MAC
header/checksum fields, not application payloads or decryption keys.
The analyzer recognizes both flat and nested EK fields from Wireshark
(`wpan.seq_no`, `wpan.seqno_suppression`, `wpan.frame_type`,
`wpan.ack_request`, `wpan.fcs`, `wpan.fcs32`, `wpan.fcs_ok`).

A captured MAC frame is eligible for the estimate only if it:

- Has a resolved, consistent EPID/PAN and two different valid short unicast
  MAC addresses, and is not explicitly bad-FCS, truncated, or malformed.
- Is a MAC Data or Command frame with ACK requested.
- Has a usable 8-bit MAC sequence number, positive frame length and explicitly
  valid FCS fingerprint.

A later eligible frame is counted as a **suspected MAC repeat** when the same
physical transmitter and directed MAC receiver, MAC type, sequence number,
frame length and checksum fingerprint are observed again within one second,
with no intervening different valid scoped transmission observed from that
transmitter. The first observation is not a repeat. The detector is scoped
to one capture session and EPID/PAN, not to the logical Zigbee originator.
Equal capture timestamps are allowed (some sniffers have coarse timestamps).
A missing/suppressed sequence number or missing FCS makes a frame ineligible,
not a zero-retry observation. MAC ACK frames are not counted. Broadcasts are
not counted. An observed intervening ineligible transmission resets the chain.

The rate is suspected repeats divided by **eligible captured frames**. It is
not the driver's retry counter, packet loss, a delivery success rate, or an
estimate of all transmitted frames. A receiver may have acknowledged a
frame the sniffer missed; a repeat may be a duplicate capture or checksum
collision. Some real retries are not seen or cannot be identified; APS/NWK
application-layer retransmissions are not counted separately. The one-second
interval is an intentionally conservative heuristic, not a standardized
retry timeout. A small sample is shown as limited evidence and does not
raise a repeat-rate alert unless the sample threshold is met.

### Reading health results

- **Needs attention:** one or more alert thresholds are met.
- **No flags:** all three evidence categories meet minimum coverage, with no
  configured alert triggered. This does not certify the device as healthy.
- **Limited evidence:** no alert is triggered, but at least one category has
  insufficient data. A flagged device can also have limited coverage.
  Inactive configured devices are included rather than silently assumed
  healthy. Missing quality, route comparison or retry sample is not zero.
- Coordinator cards show counts of involved devices, not distinct radio
  links; categories may overlap. The repeat rate in a coordinator card is
  weighted by eligible captured transmissions, not an average of device rates.
- Each device's History button opens the corresponding device and peer in
  the existing link/routing history, retaining the selected session and time
  range. If no reported peer exists, the most repeated receiver is selected
  when available. It is a link/route investigation view, not a separate
  retransmission timeline.

The health backend uses one read-only SQLite snapshot: it aggregates all
available topology links without the topology panel's graph size limit, then
streams scoped packets once for flow transitions and suspected MAC repeats.
It does not run the entire per-device history query for every device.

### Upgrade and verify

Keep your existing SQLite database, names map and key file; no export or
manual database migration is needed. Stop the capture supervisor cleanly,
copy the updated project files, restart capture using the previous arguments,
then restart the FastAPI API and frontend. The capture writer creates missing
nullable columns automatically and begins a new capture session. Historical
rows remain unchanged: they still support quality/routing analysis but
cannot produce historical retry estimates from identifiers that were not
recorded. If a sniffer or TShark build does not provide sequence, ACK request
and valid FCS fields, the repeat rate remains unavailable. No active Zigbee
probing or additional capture is performed.

Check whether the latest session contains eligible MAC fingerprints
(with the updated supervisor running):

```bash
sqlite3 data/zigbee_monitor.sqlite3 \
  "SELECT COUNT(*) AS frames, COUNT(mac_seq) AS with_dsn, COUNT(mac_fcs) AS valid_fingerprints FROM packets WHERE session_id=(SELECT MAX(id) FROM capture_sessions);"
```

The `/api/network-health` endpoint accepts window_seconds (0 for full
session, default 900), optional session_id, quality_mode (auto/cost/
neighbor_lqi, default auto), change_threshold (default 3),
retry_threshold_pct (default 10), and min_retry_frames (default 20).
Its response returns all matching network and device evidence, coverage,
flags and counts, while the UI filters and paginates locally.

```text
GET /api/network-health?window_seconds=900&quality_mode=auto&change_threshold=3&retry_threshold_pct=10&min_retry_frames=20
```

The existing capture/API endpoints and Wireshark plugin remain compatible.
Keep private coordinator data out of source control: `.gitignore` now
also matches `nvbackup*`, `shepherd*`, and `objects.jsonl` in any directory.
These files may contain sensitive keys or device details; ignore rules do not
remove files that were already tracked or erase previous Git history.

Reference for the MAC fields: Wireshark IEEE 802.15.4 display-filter reference,
https://www.wireshark.org/docs/dfref/w/wpan.html .

The packet API also includes the four optional MAC fields, allowing diagnostic
inspection of their availability without exposing decrypted payloads. Entire
session queries over long captures may take longer; the default health
window is 15 minutes.

## Network health over time

The **Network health overview** now includes three full-width, synchronized
time plots. By default they compare all resolved coordinator networks; the
Network filter narrows the plots to one EPID/PAN. Select a device in **Trend
scope** to see its own data, or choose another device in **Compare with**.
The **Trend** button in the device diagnostics table opens that device's
health trend without changing the existing detailed History button.

- **Suspected MAC retransmission rate:** repeats / eligible captured MAC
  frames, as a percentage (not packet loss). Coordinator rates are weighted
  by eligible transmissions, not averages of device percentages. The
  repeat detector is unchanged and attributes repeats to the actual MAC
  transmitter. Hollow markers indicate fewer than the selected minimum
  eligible frames in that bucket. The dashed horizontal percentage is a
  reference to the existing alert threshold; the overview still evaluates
  alerts against the full selected window.
- **Routing changes:** solid lines are observed next-hop, last-hop and
  forwarding transitions; dashed lines are advertised source-route
  transitions. Counts are attributed to devices exactly as in the overview.
  Coordinator counts sum device transitions: an advertised path change can
  be counted at both logical endpoints, and these are not unique repairs or
  routing-table update events. A first observation of a flow is a baseline,
  not a change. A bucket with comparisons but no changes shows zero; one
  without comparisons is a gap.
- **Poor reported links:** fraction of measured neighbor pairs considered
  poor using the existing Auto / reported LQI / reported cost setting.
  Each unordered peer pair counts once per network and once per incident
  device. The latest valid report per reporter within each bucket is used
  (worst measured direction; cost zero is unknown and LQI zero is valid).
  It is not a percentage of every possible link or a composite health
  score; missing link reports produce gaps. Sniffer reception LQI is not
  used as network link quality.

Use the capture session, time range and quality-filter controls above the
overview. The trend refreshes with the overview every 15 seconds for the
latest session; ended sessions selected explicitly are fixed at their
recorded end time. The automatic bucket size targets at most 300 intervals;
choose 30 s, 1 min, 5 min, 15 min or 1 h explicitly if desired. Long windows
automatically increase overly fine resolutions. Buckets are aligned to Unix
epoch time, with potentially partial first/last intervals. Hover for the
actual bucket range and count denominators; the shared zoom slider zooms all
three plots together, and Reset zoom restores the full selected period.

The analyzer retains retry and route comparison state across bucket
boundaries inside the selected window: the later frame or observation
determines the bucket for a repeat/change. No state is carried across
capture sessions or the beginning of the selected window, nor are missing
quality samples interpolated. The data are evidence about the captured
traffic, not a guarantee of how every Zigbee device behaves.

### Health timeline API

The existing /api/network-health endpoint is backward compatible.
Opt in to time series with `include_timeline=true`:

```text
GET /api/network-health?window_seconds=3600&include_timeline=true&timeline_bin_seconds=60
GET /api/network-health?window_seconds=0&session_id=1&include_timeline=true&timeline_devices=00124b0000000001:1a62:1111,00124b0000000001:1a62:2222
```

- `timeline_bin_seconds`: zero (default) chooses automatically; a positive
  value (up to 86400) sets a requested minimum resolution in seconds.
- `timeline_devices`: an optional comma-separated list of up to four full
  EPID:PAN:NWK keys (case-insensitive), in addition to the coordinator
  series. The browser allows comparing two devices at once. The endpoint
  returns 422 for invalid or reserved device identities. An otherwise
  valid requested key not present in the selected window/session is listed
  in `missing_device_keys`.

The optional `timeline` object includes `bucket_seconds` (effective size),
`requested_bucket_seconds`, `window_start`, `window_end`, `buckets` (Unix
seconds), `series` and `missing_device_keys`. Each series identifies its
scope, EPID/PAN, name, and dense chronological points. Each point includes
eligible/repeated MAC counts and percentage, sample coverage, hop and
advertised comparisons and changes, measured/poor link counts and percentage.
Unavailable percentages are JSON null. Route counts with zero comparisons
must be treated as unavailable, not successful zero-change observations.

The timeline piggybacks on the existing session-scoped, time-ordered health
scan rather than issuing a new packet query for every device or bucket.
Only selected devices get their own timeline arrays; network summaries
remain available for every coordinator. Historical data is not rewritten.

### Upgrading from network health overview

There is no capture supervisor change or SQLite schema migration in this
release. Keep your database, exported names and key configuration as-is.
Copy the updated files and restart FastAPI and Vite (or rebuild the static
frontend). Historical sessions with recorded MAC retry metadata support all
three plots; sessions without that metadata still support routing and
reported link quality, while retransmission data remains unavailable.
The existing capture workflow, plugin, and ignore rules remain unchanged.

Run regression tests with `python -m unittest discover -s tests -q` and
the frontend production build with `cd frontend && npm run build`.

## Comparing historical channel airtime with network health

The **Network health over time** panel now also plots captured channel airtime
on the same time grid as MAC repeats, routing changes and poor reported links.
Use the existing session, time range, bucket size and coordinator/device
selectors. This works with live and already recorded sessions, including
sessions before the retransmission metadata upgrade (retries remain unavailable
if their required identifiers were not recorded).

### Reading the four synchronized plots

The white line in the airtime plot is the estimated total channel utilization
from **every captured frame with a recorded positive length**, including
broadcasts, ACKs, foreign/unknown-network frames, malformed/truncated frames and
bad-FCS frames. Gray dashes show airtime that could not safely be attributed to
a resolved network. Colored lines show each selected coordinator network's
attributed airtime, or each selected device's physical short-MAC transmitter
airtime. A relay's actual transmission is assigned to the relay, not its
logical NWK originator. Network attribution includes broadcast transmissions;
it excludes explicit bad FCS, malformed/truncated frames, inconsistent PAN
IDs and unresolved EPIDs. Unattributed is not synonymous with foreign traffic.

The estimate is compatible with the live channel estimator:
(frame length + 6 PHY bytes) * 8 / 250000 seconds, divided by the actual
duration in seconds covered by the bucket. A frame's estimated airtime is
counted once in the channel total in the bucket containing its timestamp.
Within a resolved network a frame is credited to at most one physical MAC
source. Network and device scope curves overlap by definition; do not sum them
as independent contributions.

First/last partial buckets use their actual elapsed duration, not a full
nominal bucket. The tooltip shows captured versus length-bearing packet counts.
If some captured frames lack lengths the graph shows the estimated portion
and a hollow marker; a nonempty bucket with no known lengths has unavailable
airtime. A silent capture bucket shows zero *observed* airtime, which is not
proof that the channel was idle. No measurement is interpolated.

The estimate does not include unseen transmissions, energy from Wi-Fi or
other radios, CCA busy time, backoff or interframe gaps. The sniffer can miss
packets, and duplicated or overlapping frame observations and inaccurate
lengths can cause the estimated occupancy to exceed 100%. The chart retains
that raw estimate rather than silently clamping it.

### Correlation / high versus low utilization

The **Airtime and health correlation** section uses synchronized full
buckets from the selected capture session and time window. Choose:

- **Compare air load:** total captured channel (default), other captured
  airtime (total minus reliably attributed selected-scope airtime), or the
  selected network/device's own attributed airtime. The "other traffic"
  comparison helps investigate whether a scope's problems coincide with load
  elsewhere, but unresolved traffic may belong to the selected scope.
- **Scatter plot:** suspected MAC repeat rate, observed hop change rate or
  advertised source-path change rate. Each point represents a bucket and
  hovering reveals its time, airtime and exact health numerator/denominator.
  Colors identify the selected networks or devices.
- **High airtime threshold:** starts at 5%, adjustable down to 0.01%.
  This is a user-defined comparison boundary, not a standardized Zigbee
  congestion or safety limit.
- **Minimum route comparisons:** defaults to 5 per bucket and can be
  adjusted. Retransmission sample minimum follows the existing network
  health alert setting.

The synchronized time plots retain the original absolute route change
counts. For correlation, routing changes are **normalized by the number of
comparable flow observations in each bucket**, because busy networks create
more opportunities for observed changes. Observed hop and advertised path
rates are calculated separately, and network values sum device transitions
and comparisons, not unique route repairs. The MAC rate uses suspected
repeats / eligible captured transmissions. These are passive estimates,
not device-internal retry counters.

The table reports Pearson's r (linear same-bucket association from -1 to +1)
and the number of paired buckets for each scope and health metric. The
coefficient is unweighted across buckets: a bucket is one paired observation.
At least five eligible paired buckets and variation in both measurements are
required. Insufficient/constant data yields N/A instead of a misleading zero.
No p-values or causal conclusions are reported; consecutive time buckets
can be dependent. Results always use the full selected time window, not
just the zoomed portion of the synchronized graph.

The two utilization groups show denominator-weighted health rates, bucket
counts and raw numerator/denominator totals below and at/above the threshold.
Empty groups yield N/A. Correlations omit partial-duration buckets, buckets
with missing frame lengths, no captured frames or estimated channel load
over 100%, and buckets without enough eligible health observations. The
original timeline still displays available estimates for these buckets.

**Correlation is not causation**: retransmitted frames increase airtime
themselves, and traffic demand, link quality, unobserved interference and
device behavior may all affect both quantities.

### API and performance

The existing health history API remains backward compatible. Requests with
include_timeline=true automatically include historical airtime (no separate
endpoint or additional request is needed):

```text
GET /api/network-health?window_seconds=3600&include_timeline=true&timeline_bin_seconds=60
```

The timeline object has a new airtime object with bit_rate (250000),
phy_overhead_bytes (6), device_attribution (physical_mac_tx) and points
in the exact order of timeline.buckets. Each channel point includes
timestamp, duration_seconds, full_bucket, length_coverage_complete,
packets, length_packets, airtime_ms, utilization_pct, and an unattributed
object with the same four count/airtime measures. Each network or selected
device timeline point adds an airtime object with packets, length_packets,
airtime_ms and utilization_pct. All percentages are percentages of elapsed
bucket time, not shares of observed traffic; unavailable percentages are
JSON null. Correlation metrics and comparison groups are derived in the
frontend from these raw counts and percentages, without additional API calls.

The timeline's airtime calculation performs one additional SQL aggregation
over the same session and time window within the existing read-only SQLite
snapshot. It doesn't perform a per-device or per-bucket query. The existing
live /api/airtime response and attribution are unchanged; historical device
attribution is deliberately physical-MAC TX to match the health detector.

### Upgrade and validation

No capture-supervisor change, new dependency, database migration or
additional Zigbee probe is necessary when upgrading from the health timeline
release. Keep your database and configuration, replace the project source,
restart FastAPI and Vite (or rebuild the static production frontend).

Regression and correlation tests:

```bash
python -m unittest discover -s tests -q
cd frontend
node --test tests/healthCorrelation.test.cjs
npm run build
```

## Automatic network health detection and alerting

The FastAPI application now starts an independent alert monitor when its
lifespan starts. The browser does not need to be open. It observes the latest
**running** capture session only; viewed historical sessions and dashboard
history filters do not affect automatic alert rules. No packets are
transmitted and whsniff ownership is unchanged.

### Configure alerts

Edit the new `config/alerts.json` on the API host. The server checks its
configuration approximately every two seconds; save a syntactically valid
JSON file. Changes apply automatically without a restart. Missing settings
use defaults; unknown properties, invalid types, out-of-range values and
invalid JSON pause the monitor and expose an error. Existing active alerts
are preserved during an invalid configuration or temporary database error.
Setting `enabled` to false deliberately closes incidents with a disabled
or configuration-change reason. A change to valid rules closes previous
incidents administratively and resets pending streaks, rather than calling
them recoveries. Set an individual threshold to JSON null to disable its
rule.

Default configuration:

| Rule | Default trigger (per complete 60-second window) |
| --- | ---: |
| Captured channel airtime | 10% |
| Coordinator MAC repeat rate | 10% |
| Device MAC repeat rate | 10% |
| Coordinator observed hop changes | 15 |
| Device observed hop changes | 3 |
| Coordinator advertised source-path changes | 15 |
| Device advertised source-path changes | 3 |

These are initial diagnostic settings, **not standardized Zigbee limits**.
Adapt them to your environment. For quiet end devices a longer window or
lower minimum sample count may be more appropriate.

Other configuration options:

- `window_seconds`: 60 (10–3600). Non-overlapping UTC epoch-aligned
  intervals; no partial windows or overlapping evidence.
- `settle_seconds`: 5 (0–120), delay after a window ends to allow writes
  to arrive. Increasing this can help when ingest is delayed.
- `raise_after`: 2 (1–100), consecutive eligible windows at or above
  the threshold needed to open one alert.
- `clear_after`: 2 (1–100), consecutive eligible windows at or below
  the recovery threshold (and strictly below trigger).
- `recovery_ratio`: 0.8 (>0, ≤1), multiplier applied to the trigger
  threshold to calculate the recovery threshold. A 10% trigger therefore
  recovers at ≤8%; a route threshold of 3 recovers at an integer count ≤2.
- `min_retry_frames`: 20 (1–1000000) eligible captured MAC transmissions
  per scope/window, using the existing suspected-repeat detector.
- `min_route_comparisons`: 5 (1–1000000) comparable route observations
  for each separate route metric, per scope/window.
- `min_airtime_frames`: 20 (1–1000000) captured frames in a window, with
  complete recorded positive frame lengths; >100% estimated utilization
  is not considered a usable alert measurement.

Percentage thresholds must be >0 and ≤100; route thresholds must be positive
integers ≤1000000. All thresholds are inclusive. The global recovery ratio and
sample minima apply to all relevant rules. Network and device rules may be
disabled independently for each metric.

For example, default timings require two successive 60-second breaches
plus the 5-second settling delay; the poll itself may add a few more seconds.
A shorter window can detect issues faster but may have fewer usable samples.

### What gets measured and persisted

The monitor reuses the history analyzer's already validated MAC retransmission,
observed hop-change, advertised-path-change and channel-airtime calculations.
It queries a single read-only snapshot of the capture database with one
previous window for baseline context when available. That prior window can
establish a retransmission or flow comparison across a boundary, but only
measurements in the new half-open interval [start, end) count towards
alerting. Very sparse flows may have no previous observation in this bounded
context. Network retry rates are totals of eligible frames and suspected
repeats, not averages of device percentages. Network route counts sum
per-device transitions (not unique repairs); observed and advertised changes
are checked separately. Channel airtime includes all captured frames with
known lengths, even unresolved, foreign and bad-checksum frames.

Low sample counts, insufficient route comparisons, missing lengths, missing
retry metadata, or an unobserved scope do not count as zero or as successful
recovery. They reset consecutive streaks, while existing active incidents
remain active with unavailable evidence. The monitor evaluates the newest
completed window only; it does not replay old sessions or missed windows
after API downtime. A skipped window resets persistence streaks. The
session must be marked running, but no sensor data are manufactured when
a capture is silent or crashes without closing its session.

Alert incidents, pending/recovery streaks and the last evaluated window are
transactionally stored in a **separate SQLite file**, by default
`data/zigbee_monitor_alerts.sqlite3` (derived from your capture database's
filename). Restarting the API preserves incident identities, deduplication
and history. Only one incident is opened for a scope/metric until recovery or
administrative closure. A session ending/changing closes its incidents
without marking them recovered. Historical alert records remain stored;
no automatic purge is performed. This file may be backed up separately.
The original capture database is opened read-only by the API, and no
capture schema migration is necessary.

### Dashboard and notifications

The new **Automatic network alerts** panel appears above Network health.
It displays active incidents, pending counts, monitor status, the last
evaluated time, captured evidence, trigger/recovery thresholds, peak severity,
scope and session. Filter by scope, issue or device name, and expand Alert
history to see recently closed and recovered incidents. Device alerts link
to device history. Expand Alert configuration to see the currently applied
server settings and the file location.

The server writes an alert-open warning and a recovery/administrative-close
message to its logs, even with no browser connected. The dashboard polls the
read-only endpoint every five seconds. Click **Enable browser notifications**
to opt in to system notifications for newly observed incidents while the
dashboard is open (if the browser supports Notifications and grants
permission; localhost/HTTPS normally required). The initial snapshot does
not notify existing incidents again. This is not a background push service;
no email, MQTT, webhook or external service is configured by default.

### API and installation

The read-only endpoint:

```text
GET /api/alerts?limit=100
```

returns monitor configuration/status, every active incident and the most
recent closed/recovered incidents (limit 1–500). Each incident includes its
persistent ID, metric, scope, threshold, recovery threshold, first breach
window end, opening/ending time, last usable observation, current evidence
availability and peak value. Configuration is edited on the API host rather
than exposed as an unauthenticated write endpoint. Existing REST endpoints
and WebSocket protocol remain unchanged.

Restart the API and frontend after copying the updated project. The default
launch command remains the same. Optional new CLI arguments let you override
the config and alert database:

```bash
python3 backend/api.py --database data/zigbee_monitor.sqlite3 \
    --alerts-config config/alerts.json \
    --alerts-database data/zigbee_monitor_alerts.sqlite3
```

Run one API process/worker for normal deployments. Alerts require the API
process to keep running, write permission for the separate alerts database,
and an active capture. The dashboard can otherwise continue using the
existing read-only data APIs. If moving or renaming the capture DB, specify
the matching alerts DB explicitly to keep incident history. Alert DB files
are ignored by Git under the default naming convention and data directory.

Run tests with `python -m unittest discover -s tests -q`; for frontend
correlation tests and build, use `cd frontend`,
`node --test tests/healthCorrelation.test.cjs` and `npm run build`.

## MQTT alerts for ioBroker

This release adds an optional independent MQTT publisher to the server-side
alert engine. It publishes only alert lifecycle and current alert status
information, not packet payloads, network keys or decrypted Zigbee traffic.
The capture supervisor, exporter, Wireshark plugin, alert thresholds and
existing capture database are unchanged.

### Install and configure

MQTT is disabled until explicitly enabled. To use it, install the optional
Paho MQTT 2.x client in the same Python environment that runs FastAPI:

```bash
python -m pip install -r requirements-mqtt.txt
cp -n config/mqtt.example.json config/mqtt.json
```

Edit your own ignored `config/mqtt.json`. Example for an MQTT broker at the
ioBroker host (replace the hostname, username, port and prefix as needed):

```json
{
  "enabled": true,
  "host": "iobroker.local",
  "port": 1883,
  "client_id": "zigbee-monitor",
  "topic_prefix": "zigbee-monitor",
  "username": "zigbee-monitor",
  "password_env": "ZIGBEE_MQTT_PASSWORD",
  "tls": false,
  "ca_file": null
}
```

For an unauthenticated local test broker, set username and password_env to
null. For authentication, set the named environment variable in the API
process before starting it (Bash example avoiding a password in shell
history):

```bash
read -rs -p "MQTT password: " ZIGBEE_MQTT_PASSWORD; echo
export ZIGBEE_MQTT_PASSWORD
```

For a service, use a protected service environment file or equivalent secret
management. Never put actual credentials in the example file or Git.
The MQTT password is not returned by the REST API or included in event
payloads. For encrypted connections set tls to true, select the broker's
TLS port (often 8883), and optionally set ca_file to your CA PEM file
(absolute or relative to the MQTT config directory). The client verifies
certificate trust and broker hostname; there is no insecure-skip option.
Use TLS when carrying credentials or sensitive alert data over an untrusted
network. A trusted private broker with restricted publish permissions is
recommended. Each monitor needs a unique client_id and topic_prefix when
sharing a broker, to avoid competing connections and overwritten retained
state.

Restart FastAPI after enabling/disabling MQTT or changing its settings
(alert thresholds in alerts.json still hot reload). The default optional
config path is config/mqtt.json. If the file is absent, MQTT stays disabled.
To specify another location:

```bash
python3 backend/api.py --database data/zigbee_monitor.sqlite3 \
    --mqtt-config config/mqtt.json
```

The example is checked in; the local config is ignored by Git. Invalid
MQTT configuration, absent credentials or missing optional dependencies do
not disable the core monitor. Once valid settings enable MQTT, incidents are
queued even if the client dependency or broker is temporarily unavailable.
A malformed configuration at startup cannot establish a delivery destination;
the regular alert history still works.

### Topic contract

With topic_prefix zigbee-monitor, subscribe to `zigbee-monitor/#`:

| Topic | QoS | Retain | Payload |
| --- | --- | --- | --- |
| zigbee-monitor/alerts/events | 1 | No | JSON event: raised, recovered, or closed |
| zigbee-monitor/alerts/active | 1 | Yes | JSON object with active_count and active incidents |
| zigbee-monitor/alerts/active_count | 1 | Yes | Integer count of active incidents |
| zigbee-monitor/status | 1 | Yes | JSON publisher online/offline and monitor status (when online) |

The event stream is the automation interface. Each event contains
schema_version, source_id (the configured client ID), event_id (unique UUID,
stable for retries), event (raised, recovered or closed), timestamp (Unix
seconds), and incident (the same incident record as the REST alert history,
including its ID, scope, session, network identity, device identity,
metric, threshold, last_value, peak_value and timestamps).
A recovered event means evidence met the configured recovery rule; a closed
event means an administrative action such as a session ending or rule change.
Do not interpret closed as proof of healthy operation.

Example (illustrative, real event includes additional incident fields):

```json
{
  "schema_version": 1,
  "source_id": "zigbee-monitor",
  "event_id": "4121b7fb7e944aa795fb1259d4ba5547",
  "event": "raised",
  "timestamp": 1798506005,
  "incident": {
    "id": 42,
    "status": "active",
    "session_id": 7,
    "channel": 11,
    "scope": "device",
    "scope_id": "00124b0000000001:1a62:1111",
    "network_id": "00124b0000000001:1a62",
    "name": "Kitchen sensor",
    "metric": "retry_pct",
    "last_value": 25,
    "threshold": 10,
    "recovery_threshold": 8
  }
}
```

Use the retained active JSON as the authoritative current incident list
when connecting later; active_count is a convenient numeric state. The two
retained topics are separate MQTT messages and may briefly differ while
updating. Event messages are not retained, so an incident from before MQTT
was enabled is not replayed as a new event. Existing active alerts are
included in the current snapshot. The publisher sends status and current
state on connection and updates them on changes or roughly every 30 seconds.
The offline status is published on graceful shutdown and configured as the
MQTT last will for unexpected disconnection. Publisher online does not
prove that capture is running; inspect monitor_status too. If the monitor's
state cannot be read, it does not overwrite the retained active state with
an invented empty list.

### Use in ioBroker

Configure the ioBroker MQTT adapter either as a client of the same MQTT
broker or as the broker that the monitor connects to. Subscribe to
zigbee-monitor/# and inspect the created states under the adapter instance.
The exact state ID depends on the adapter's configured topic mapping.
Keep the event topic as a JSON string or adjust the script for its JSON
parsing configuration.

For example, an ioBroker JavaScript adapter script can listen to event
updates (replace the state ID below with the one actually created in your
Objects view):

```javascript
const EVENT_STATE = "mqtt.0.zigbee-monitor.alerts.events";
const seen = new Set();

on({ id: EVENT_STATE, change: "any" }, (obj) => {
    try {
        const val = obj.state.val;
        const message = typeof val === "string" ? JSON.parse(val) : val;
        if (!message || !message.event_id || !message.incident) return;
        if (seen.has(message.event_id)) return;
        seen.add(message.event_id);
        if (seen.size > 2000) seen.delete(seen.values().next().value);
        const a = message.incident;
        log("Zigbee " + message.event + ": " + a.name + " / " +
            a.metric + " = " + a.last_value + " (threshold " + a.threshold + ")");
        // Add your own notification or automation here.
    } catch (e) {
        log("Invalid Zigbee alert JSON: " + e.message, "warn");
    }
});
```

The sample deduplication set is in memory only. Persist processed event_id
values in ioBroker, or make actions idempotent, if repeated automation
actions must be avoided across restarts. Use received event timestamps for
delayed incident notifications (a backlog may represent an already recovered
condition). Prefer the retained active state for any automation deciding
whether an incident is currently active.

To check the broker independently, if you have the Mosquitto CLI installed:

```bash
mosquitto_sub -h iobroker.local -p 1883 -t 'zigbee-monitor/#' -v
```

Add your broker's authentication/TLS options as appropriate. Do not put
secrets in a publicly visible command transcript.

### Delivery guarantees and diagnostics

Whenever the MQTT destination is enabled at API startup, opening, recovering
or administratively closing an incident atomically inserts an event into a
durable outbox in the existing **separate alert SQLite database**. The
publisher drains it in chronological insertion order with MQTT QoS 1.
Events are deleted from the outbox only following PUBACK from the broker.
Paho reconnects and the publisher retries failed sends independently of
alert evaluation. Pending events survive API or broker outages and API
restarts. QoS 1 is at-least-once delivery to the broker, not exactly-once
processing by ioBroker or proof that a subscriber received an event.
A retry after an ambiguous acknowledgement can deliver an event again;
event_id remains identical and consumers should deduplicate it.

The outbox is bound to the broker host/port, TLS choice, username, client ID
and topic prefix at the time the event was queued. Changing those settings
does not silently forward pending incidents to a different destination.
Such entries remain held in SQLite until that original destination is
configured again. Password rotation using the same username does not change
the destination. Disabling MQTT stops sending and queuing new events; it does
not erase previously queued events. There is no automatic outbox purge:
if the broker is disconnected indefinitely, the queue can grow with
incident transitions.

The Automatic network alerts panel and GET /api/alerts now show MQTT
state (disabled, connecting, connected, retrying or configuration error),
broker/prefix, queued event count, count held for other destinations, last
successful event timestamp in this publisher process and any delivery error.
The MQTT status contains no password or password environment variable.
Use one API process/worker for normal deployments; run additional monitors
under unique client IDs and topic prefixes. MQTT does not subscribe to
command topics or control Zigbee devices.

The publisher automatically creates its outbox table in the alerts database
on startup/first use. No manual migration of the capture database or capture
supervisor restart is needed. Restart the API and frontend after copying the
updated files. MQTT remains entirely optional for installations that don't
need it.

### Tests

Run the standard backend suite using
`python -m unittest discover -s tests -q`. A separate optional loopback
broker test is included: install requirements-mqtt.txt and the test-only
amqtt package, then run `python -m unittest tests.test_mqtt_broker -v`.
The actual protocol test checks QoS 1 delivery, event order, retained current
state, no retained lifecycle events and graceful offline status. No
external broker or ioBroker installation is necessary for these tests.

### Third Reality 3RDS17BZ

See [Third Reality 3RDS17BZ battery support](docs/THIRD_REALITY_3RDS17BZ.md)
for upstream-verified mapping, IAS evidence, and passive verification.
