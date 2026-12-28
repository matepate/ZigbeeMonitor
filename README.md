# Zigbee Monitor — Live traffic and device message analysis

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
