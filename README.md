# Zigbee Monitor — Capture and TShark integration

This is milestone 1 of the Zigbee monitoring project. It starts one Nordic
`whsniff` capture, feeds the captured PCAP stream to TShark, and saves both
the raw capture and optional decoded JSON Lines events.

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
- the complete TShark EK packet object under `tshark`

The complete TShark object is retained because field availability and names
can vary with Wireshark versions and packet types. The next milestone will
normalize these into the monitoring application's stable event schema.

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
- TShark EK output is retained in full to avoid losing fields needed later.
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
availability varies by Wireshark version and packet type; raw TShark EK data
remains embedded in each JSONL event for later field-mapping refinement.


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
