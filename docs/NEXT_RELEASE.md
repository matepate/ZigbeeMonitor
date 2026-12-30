# Adaptive battery and device monitoring — release candidate

This candidate extends the device-monitoring release. It remains entirely passive: no messages are sent to the Zigbee network. It uses the same capture process, capture SQLite database, separate alert SQLite database, API and Docker Compose arrangement.

## Upgrade

1. Stop the old capture supervisor. Back up the capture and alert databases using the existing backup procedure. Keep the prior source and config files.
2. Run the existing `exporter/export_zigbee_epid.py --network ... --output data/zigbee_devices.tsv` command again (repeat `--network` and your ioBroker options as before). Use a full export, not `--types-only`.
3. Install the candidate code. Merge settings from `config/alerts.json` into your local configuration, preserving MQTT credentials, keys, retention and paths. Merge the shipped `lumi-sen-ill-mgl01-fcc0` and both `ikea-tradfri-motion-*-battery` definitions into your existing `config/battery_decoders.json`, replacing any earlier experimental definition with the same name. If you manually installed the earlier suggested exact-build IKEA rule `ikea-e1525-e1745-legacy-battery`, remove it so it does not shadow the shipped upstream-verified range. Preserve your other verified custom definitions and keep unverified examples disabled.
4. Restart the capture supervisor (host or capture overlay), then rebuild/restart the API and frontend with the existing `docker compose up -d --build` workflow. The capture writer automatically adds the new tables and columns. No SQL data conversion or external dependency is required.
5. Check `GET /api/device-monitoring`, and the Battery & device activity dashboard. Confirm a known device's IEEE, ExtPANID, manufacturer and model. Allow the learning period to accumulate live evidence.

Do not run two capture writers on the same DB. The existing PCAP-disabled configuration remains supported.

## Metadata and identity

The new `zigbee_devices.tsv.metadata.json` file accompanies the original unchanged TSV, .types.tsv and .power.tsv files. It contains exact exported IEEE, network IDs, coordinator, model/manufacturer strings, ioBroker name, firmware, software build and battery type if explicitly present. Missing values are null. No firmware or battery chemistry is inferred. Commercial model is exported only if a distinct source field exists. Re-export after changes to network addresses; the capture freezes its inventory at startup. Conflicting metadata is rejected. An IEEE source address in a frame is used to reject a contradictory short-address mapping.

Persistent state uses lowercase `extpanid:ieee` (16 hex digits each). Existing API and graph short identities remain `extpanid:pan:nwk`. A short-address-only export retains the old per-session behavior and does not learn persistent intervals. A frozen map cannot detect an address reassignment if the packet has no explicit IEEE address; correct, current exports are essential. Same-PAN ambiguous networks remain unresolved.

## Decoder framework

`backend/battery_decoders.py` separates typed decoder functions from packet normalization and storage. The registry produces normalized field-level events; it does not retain proprietary payload bytes or keys. Standard ZCL 0x0001 attributes 0x0020 (100 mV units) and 0x0021 (half-percent units) and IAS 0x0500 status bit 3 are enabled without a fingerprint. Global reports and read responses are accepted; invalid, sentinel, ambiguous, malformed, encrypted and truncated reports are excluded or represented as unknown, never zero. IAS status notifications are separate from percentage readings.

| Decoder | Candidate support | Validation status |
|---|---|---|
| Standard ZCL | Voltage and percentage | Synthetic EK unit tests; official field registry |
| IAS Zone | Status attribute and status-change notification | Synthetic EK unit tests; official field registry |
| LUMI `lumi.sen_ill.mgl01` | FCC0/00F7 tag 1, unsigned 16-bit little-endian millivolts | Enabled; five distinct captured payloads, 12 frames, compared with ioBroker; firmware unspecified |
| Other Xiaomi/Aqara/Lumi | FF01 and FCC0/F7 typed tag blobs; FF02 raw structure | Parser tested synthetically; per-model/firmware and EK payload exposure pending |
| Tuya/MOES/Avatto | Typed EF00 datapoint payload, exact manufacturer/model fingerprint and configured command/type | Parser tested synthetically; no universal TS0601 mapping; real mappings pending |
| IKEA E1525/E1745 | Exact `IKEA of Sweden / TRADFRI motion sensor` with numerical software-build ranges | Upstream verified; synthetic regression reports for actual exported build `2.0.022`, no local RF samples |
| Other IKEA | Exact manufacturer/model/firmware or software build scaling override | Configuration and scaling tested synthetically; other models/builds pending |
| Custom | Explicit attribute field, scaling, enumeration, calibrated voltage curve | Configuration tested synthetically |

Xiaomi's known tag-1 voltage convention and FF02 structure element ordering were reviewed against ZHA handlers. IKEA's differing historical percentage scale was confirmed upstream; it is deliberately not applied globally. All requested Xiaomi models (`lumi.sensor_ht`, `lumi.weather`, `lumi.sensor_magnet`, `lumi.sensor_magnet.aq2`, `lumi.sensor_motion`, `lumi.sensor_motion.aq2`, `lumi.sensor_switch`, `lumi.sensor_switch.aq2`, `lumi.vibration.aq1`, `lumi.sensor_wleak.aq1`, `lumi.motion.ac02`, `lumi.magnet.ac01`) still require actual model/firmware verification. The disabled example definitions are candidates/templates, not supported-device guarantees.

### Verified illuminance sensor: LUMI `lumi.sen_ill.mgl01`

The delivered definition matches the exact manufacturer `LUMI` and model `lumi.sen_ill.mgl01`. The 2026-12-30 capture contains attribute reports for cluster 0xFCC0 / attribute 0x00F7 (octet string, type 0x41), exposed as `zbee_zcl.attr.ostr` by TShark. Tag 0x01 / type 0x21 contains 3132, 3134, 3134, 3134 and 3138 mV in five distinct payloads (12 frames). Standard ZCL 0x0020 reported 3100 mV; ioBroker reported 3133 mV. The five original byte strings are regression fixtures in `tests/fixtures/lumi_sen_ill_mgl01_fcc0.json` (without network or device addresses). Tests reconstruct the relevant EK fields; this is not a full PCAP replay. The actual unit's firmware was not supplied, so compatibility with every firmware is not established. Other tags are not interpreted as battery readings. No percentage or chemistry is inferred from this voltage.

The model-specific definition sets `voltage_preference_seconds: 10800` (three hours, a conservative window based on the approximately 55-minute observed reporting interval). Before the first valid proprietary report, standard voltage is used. During the window, the most recent valid proprietary voltage and its original timestamp/decoder remain selected, even when a standard report arrives later. On expiry, a newer valid nonpreferred report is selected if available; otherwise the last known proprietary voltage stays visible with a stale label. A new valid proprietary report immediately restores preference. Invalid or malformed reports do not erase a valid preferred reading. No voltage-only report clears a percentage.

Both measurements are retained in normalized history, with `voltage_preference_seconds` identifying preferred-source reports. Separate source state survives retention and restarts for IEEE-identified devices. The dashboard shows millivolts, the selected decoder and source status; the history chart distinguishes preferred and other source readings. Merely switching between coarse and precise sources is not counted as a battery-value change.

### IKEA TRÅDFRI motion sensor (E1525/E1745)

The [upstream device definition](https://github.com/Koenkk/zigbee-herdsman-converters/blob/master/src/devices/ikea.ts) selects the [IKEA battery converter](https://github.com/Koenkk/zigbee-herdsman-converters/blob/master/src/lib/ikea.ts). For the exact Zigbee manufacturer `IKEA of Sweden` and model ID `TRADFRI motion sensor`, two enabled definitions interpret standard Power Configuration cluster 0x0001, attribute 0x0021:

| Exported software build | Scale | Valid raw values | Level |
|---|---|---|---|
| Before 2.4.0, including 2.0.022 | × 1 | 0–100 | upstream_verified |
| 2.4.0 and later, including 24.4.5 | × 0.5 | 0–200 | upstream_verified |
| Missing/unrecognized build | Standard ZCL × 0.5 fallback | 0–200 | experimental |

Build components are compared numerically, not lexicographically; zero padding is accepted. Non-numeric builds, prereleases, and other unrecognized formats don't match a range. Exact build/firmware overrides take priority over a range; conflicting equally specific rules are not selected. Invalid raw values (including 255) are unknown, including legacy values 101–200: they cannot fall through to the generic scale. Other models are unaffected. This is a reference-backed interpretation of device reports, not a local capture validation or a voltage-derived estimate. No battery report means no actual battery percentage. The supplied ioBroker build is `2.0.022`; a correctly exported metadata sidecar is required. Re-export if firmware changes.

### Decoder verification levels

Each normalized battery event has a `verification_level`:

| Level | Meaning |
|---|---|
| `capture_verified` | Mapping confirmed against real captured payloads for the fingerprint (LUMI illuminance sensor) |
| `upstream_verified` | Mapping supported by a specific established upstream implementation, or standard ZCL/IAS specification; not confirmation of this installation's RF captures |
| `experimental` | Unconfirmed candidate, ambiguous build fallback, or legacy custom mapping without explicit verification |

The configuration accepts these three strings only. `experimental` remains a compatibility boolean and is derived from the verification level for new events; an explicitly contradictory boolean is rejected at startup. Legacy custom definitions without a level remain loadable but are conservatively experimental unless they are the previously verified LUMI mapping. Declare a level explicitly after checking the relevant evidence. Old events and state without a level are classified at read time: known standard decoders are reference-backed; the prior nonexperimental LUMI fingerprint is capture verified; old IKEA motion-sensor standard percentage readings and unclassified custom events are experimental. Historical values and timestamps are preserved rather than recalculated.

The API exposes the per-reading percentage, voltage, low alarm and state levels independently. Preferred/fallback voltage keeps its own level. Battery history includes the event-level status and the software build recorded at event time (null for legacy rows), and dashboard rows, detail history and a verification filter use the same labels (green, blue, amber). Battery percentage/IAS alert measurements, including MQTT incident `last_measurement`, carry their source verification level. Existing low-battery thresholds are unchanged, so experimental readings may still raise explicitly marked alerts; lifetime/discharge/replacement analytics require a contiguous comparable verified percentage history and exclude experimental readings.

### Custom definitions

Copy a verified definition from `config/battery_decoders.example.json` into `config/battery_decoders.json` (schema version 1), set the actual fingerprint and field, and set `enabled: true`. JSON only; there is no YAML dependency. The capture validates definitions at startup and refuses invalid settings. The optional CLI setting is `--battery-decoders PATH`. Use `verification_level: "experimental"` until reference or real-payload evidence is available. Numeric range keys `software_build_id_min` (inclusive) and `software_build_id_before` (exclusive) are optional and cannot be combined with an exact `software_build_id`. Exact firmware/build matches take priority, then version ranges, then model-only rules; equally specific conflicting definitions are ignored rather than resolved by file ordering.

Supported kinds: `attribute` (single attribute ID and explicit numeric EK field), `xiaomi_tagged` (complete tag blob and tag), `xiaomi_struct` (complete FF02 structure bytes), `tuya` (complete decoded command payload, explicit datapoint/type/command list), and `standard_scale` (requires firmware/build fingerprint). Outputs are `battery_pct`, `battery_voltage_mv`, `battery_state`, or `battery_low`; enum mappings require exact values. Optional `voltage_curve` is a strictly sorted array of [millivolts, percentage] calibration points; values outside the curve are not extrapolated. A voltage-only report never clears a valid percentage. An estimated percentage never displaces a valid reported one. To prefer a verified higher-resolution voltage source, specify `voltage_preference_seconds` (integer, 1–604800; allowed only on voltage definitions). Omit it for normal latest-report behavior.

Run `scripts/check_battery_fields.sh` locally with Wireshark/TShark 4.2 to enumerate fields, then inspect complete EK records from your own private captures (including read-response status and direction). Do not feed encrypted bytes into a proprietary decoder or assume that a generic payload field is the command body. Flattened arrays of unrelated attributes are intentionally rejected. Reference sources (reviewed, no code copied): [zigbee-herdsman-converters](https://github.com/Koenkk/zigbee-herdsman-converters) (MIT), [zha-device-handlers](https://github.com/zigpy/zha-device-handlers) (Apache-2.0), [deconz-rest-plugin](https://github.com/dresden-elektronik/deconz-rest-plugin) (BSD-3-Clause). Wireshark [ZCL field reference](https://www.wireshark.org/docs/dfref/z/zbee_zcl.html) and [IAS field reference](https://www.wireshark.org/docs/dfref/z/zbee_zcl_ias.zone.html) list relevant fields introduced before 4.2.

## Learning and alerts

The capture maintains separate last transmission, last battery report, percentage/voltage timestamps, and last battery value change. Per-device samples count inter-burst transmission intervals (minimum 5 s) and report intervals (minimum 1 s); at most the latest 512 samples per kind are retained, with a cumulative valid interval count/coverage. Median, mean and maximum describe that bounded sample window. The default 14-day learning period and minimum 8 intervals require uninterrupted observed intervals, with accumulated learning across restarts but no interval crossing a session/heartbeat gap. Repeat frames with identical valid MAC FCS, sequence, endpoints and length within one second are suppressed for telemetry but kept for packet metrics.

A regular series must have bounded interval variation; highly irregular or unlearned battery/end devices do not generate default inactivity alarms. Learned alert intervals allow multiple expected reports (default 3× median, at least 1.25× maximum and a 5-minute floor). Negative alerts need continuous current capture coverage and recent network evidence. A failed decryption resets the missing-battery observation barrier, but valid header transmissions can still count for last seen. Impossible-to-observe packet loss is not measured; gaps cannot prove a device has failed. A fully unobserved network will suppress negative alerts rather than claim its devices are dead.

Global defaults include 20% low, 10% critical, 72h missing/168h very missing battery, 24h inactivity/72h extended inactivity. Critical, adaptive missing and extended inactivity require IEEE metadata; legacy fixed rules remain compatible. Adaptive report thresholds apply only after cadence is learned or explicitly configured. Additional state flags give rapid discharge and possible replacement incidents; the existing alert state machine supplies hysteresis, consecutive windows, recovery, deduplication and configurable cooldown (candidate config: 300 seconds). MQTT forwarding uses the existing durable outbox. Sessions still administratively close existing incidents; an administrative close is not evidence of physical recovery.

Example overrides in the `device_monitoring` object of `config/alerts.json`:

```json
{
  "learning_days": 14,
  "minimum_interval_samples": 8,
  "interval_multiplier": 3,
  "networks": {
    "00124b0000000001": {"battery_low_pct": 25}
  },
  "devices": {
    "00124b0000000001:00158d0000000011": {
      "event_driven": true,
      "inactivity_hours": null
    },
    "00124b0000000001:00158d0000000022": {
      "battery_missing_hours": 96,
      "inactivity_hours": 48
    }
  }
}
```

Override precedence is global, ExtPANID, ExtPANID:PAN, legacy short device key, stable IEEE key. Fixed intervals are explicit overrides; null disables the threshold. `event_driven` suppresses automatic negative alerts; an explicit inactivity threshold is still an operator choice.

MQTT's existing raised/recovered incident envelope carries e.g. `metric: "ias_battery_low"`, `value: 1`, `threshold: 1`, `stable_key`, `scope_id`, and timestamps for evaluation/observation. Percentage and IAS incidents carry relevant source and decoder metadata, including `verification_level` in the incident's `last_measurement`. Existing topics, event IDs, and QoS behavior are preserved.

## History, analytics and dashboard

`GET /api/battery-history?device_key=00124b0000000001:00158d0000000011&limit=500` returns normalized events in time order; session-local short IDs are also accepted, optionally with `session_id`. Each event includes decoder, cluster, attribute/datapoint/command, source, values, software build (when available), verification level and compatibility experimental flag, plus the optional preferred-voltage freshness window.

The existing packet age policy also deletes battery history; the row ceiling is applied independently to battery events, and the total size target may prune battery history. Compact current readings and bounded learning samples survive packet/history pruning. Lifetime projections use only comparable nonexperimental reported percentages, daily medians, robust median slope, at least five distinct observed days spanning seven days, a meaningful decline, and a consistency guard. Estimates are low/medium confidence, not guarantees. A >=20-point jump suggests a possible replacement, not proof; changing decoders resets comparable history. Rapid discharge defaults to 10 percentage points/day and requires separated comparable reports.

The battery panel filters by coordinator, manufacturer, model, battery state and search. Open **Battery detail** to see learning progress, median/mean/maximum intervals, history, decoder and a confidence-qualified lifetime estimate. The main alert panel displays current incidents independently.

## Verification and limits

Automated tests use synthetic EK records, not real RF traffic; the dashboard screenshot generator uses a synthetic SQLite database and no real device information. Test live capture on your receiver, with and without PCAP, and the installed TShark 4.2 before calling manufacturer rules production-ready. Validate actual EF00 command bodies, FF02 and malformed Xiaomi length variations, firmware scaling, OEM fingerprints, packet loss under load, and MQTT broker delivery in your deployment. No real capture or USB sniffer is provided in this workspace.

The previous release's screenshots are retained for context. To generate the updated screenshots including `19-adaptive-battery-detail.png`, build the frontend and run `python scripts/generate_dashboard_screenshots.py --chromium /path/to/chromium --new-panels-only`. The current workspace has a Chromium launcher but not its browser binary, so updated screenshots could not be rendered here.
