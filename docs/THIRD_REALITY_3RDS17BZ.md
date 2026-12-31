# Third Reality 3RDS17BZ contact sensor

The provided capture from 2026-12-31 contains seven successfully decrypted
IAS Zone cluster `0x0500` notifications (command `0x00`) with a clear
low-battery flag, and no captured Power Configuration `0x0001` battery
attributes. This verifies the *clear flag*, not a numerical battery level.
A clear flag must not be interpreted as 100% or as a voltage reading.

## Upstream mapping

The upstream Zigbee-herdsman-converters [Third Reality device
definition](https://github.com/Koenkk/zigbee-herdsman-converters/blob/master/src/devices/third_reality.ts)
for the 3RDS17BZ uses standard battery and IAS contact-alarm converters.
It reads the Power Configuration battery percentage on endpoint 1 during
configuration and identifies the model as battery powered even if the device
incorrectly declares mains. [Zigbee2MQTT model documentation](https://www.zigbee2mqtt.io/devices/3RDS17BZ.html)
lists battery percentage, voltage and low-battery flag; the numerical
percentage can take up to 24 h to be reported. The proprietary FF01 cluster
in this definition is for a door-opening delay, not battery level.

| Source | Interpretation | Verification |
|---|---|---|
| 0x0001 / 0x0021 | Reported percentage = raw / 2, valid raw 0–200 | upstream_verified |
| 0x0001 / 0x0020 | Voltage = raw × 100 mV, valid raw 0–254 (255 unknown) | upstream_verified |
| 0x0500 Zone Status bit 3 | Boolean low-battery alarm, not a percent | standard decoder; clear value observed in user capture |

ZigbeeMonitor includes an explicit manufacturer/model percentage profile
`third-reality-3rds17bz-standard-battery-third-reality-inc` matches the
actual exported fingerprint `Third Reality, Inc` / `3RDS17BZ` (confirmed
by the user's `--list-devices` output). The legacy profile
`third-reality-3rds17bz-standard-battery` remains for `ThridReality Inc.`.
These are two exact fingerprints for the same upstream standard mapping.
The standard scaling is independent of firmware based on the upstream
model definition; null firmware and software build ID are accepted.
Generic standard fallback remains available for other fingerprints. The voltage
and IAS sources intentionally retain their generic, already tested decoders.
The model's power-source correction applies to the exact 3RDS17BZ model ID.
Unknown percentages/voltages stay NULL; a subsequent IAS event retains any
previous numeric value and its original timestamp. The dashboard now
shows the clear alarm flag as well as an asserted alarm, with freshness
and source. A clear flag is not an all-clear indication for battery
capacity.

## Verify with real captures

Keep capturing passively (at least a day if possible). Use the existing
offline `scripts/verify_battery_decoders.py` with your actual PCAP, exported
map, decryption-key configuration and stable device key. The verification
output should show the matching percentage profile. Only actual valid
`0x0001` attribute reports or successful read-attribute responses can
validate the numerical battery value; compare them with ioBroker. If
ioBroker already has a value, it may come from an earlier pairing/read
transaction not present in the capture. The monitor does not issue
on-air queries, configure reporting or change the device. Inspect in
Wireshark with this display filter (current NWK address from your sample):

```
zbee_aps.cluster == 0x0001 && zbee_nwk.src == 0xc7ad
```

If the NWK address changes, use the device's current address and
corresponding network. Synthetic regression cases check percentage and
voltage scaling, reserved values, both IAS states, read-response status,
and numeric history preservation. Raw numeric capture validation is
still outstanding; these synthetic tests are not PCAP replay.

### Second capture verification (2026-12-31)

The second verifier output contains 64 source frames with observed
decryption; 38 are candidate IAS Zone notifications (0x0500, command 0x00,
valid FCS), all with `battery_low: false`. There were no decoded Power
Configuration battery attributes, 26 frames without a decoded cluster,
and two invalid EK lines. This confirms interoperability of the IAS clear
flag in this sample, not the numerical percentage/voltage decoder or an
asserted low alarm. Repeated notifications may include retransmissions;
38 frame events does not prove 38 unique reports. This analysis uses
the pasted verifier output, not raw PCAP replay.

The reported `Matching custom definitions: (none)` is independent of the
generic IAS decoder. The enhanced verifier prints the definitions path,
the inventory's manufacturer/model/firmware/build fingerprint, and any
same-model definitions when no exact rule matches. It also reports
`battery_measurements` counts (reported/estimated/unknown percentages,
voltage, alarm asserted/clear, battery state) so IAS-only captures cannot
be mistaken for numerical validation. Check the exported fingerprint and
that the active definitions file contains the appropriate exact profile.
The user's subsequent exported inventory confirmed that the manufacturer
was `Third Reality, Inc`, rather than the earlier `ThridReality Inc.`.
The new rule corrects the missing match without changing percentage
scaling, voltage decoding or the IAS flag. The verifier should now show:

```
Matching custom definitions: third-reality-3rds17bz-standard-battery-third-reality-inc
```

This confirms fingerprint selection only; a captured numerical report
is still needed before promoting the rule to capture_verified.
