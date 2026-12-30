# Historical dashboard

## Historical packet activity

The **Packet activity & historical traffic** panel replaces the former
recent-packet sample histogram. Select 15 minutes, 1, 6 or 24 hours, 2, 7,
14 or 30 days, or Custom duration (minutes/hours/days, from 1 minute to
30 days). Click **Apply range** after editing a custom duration. The
window ends at the time of the request. Select the radio channel (by
default the latest capture channel). The panel reads all retained
sessions on that channel, even after capture restarts. It does not merge
different radio channels into one utilization rate.

The chart automatically selects a bucket width, returning at most 180
buckets. Packet bars count captured frames, including invalid checksums
and repeated observations; they are not counts of unique Zigbee messages.
The dashed line shows the percentage of each bucket covered by recorded
session intervals. The airtime chart estimates utilization during those
intervals from available frame lengths and the 250 kbit/s PHY rate.
Diagnostic charts show malformed, truncated and expert frames, and
explicitly invalid FCS values. Absence of FCS status is not zero errors.

The selected interval is clipped to the database's retention watermark,
session boundaries and persisted heartbeat (or last retained packet for
legacy unclosed sessions). Gaps are null rather than zero. A recorded
session interval is only a coverage proxy: it cannot prove that the
receiver was operational throughout, quantify loss, or establish that a
silent channel was idle. Overlapping sessions may contain double-counted
frames; rates and utilization are withheld in overlapping buckets.
Missing frame lengths also suppress utilization. Estimated airtime is
not measured radio busy time.

Short ranges (up to 1 h) refresh once per minute. Longer ranges refresh
on selection or manually, to avoid repeatedly scanning large retained
packet histories. The API aggregates in SQLite with bounded output
resolution, but large retained datasets can still take time to query.
There is no new history store, migration or PCAP requirement. Retention
still applies; a 30-day selection cannot restore previously removed data.
Existing live metrics, recent packets and the rolling channel-airtime
panel remain live.

API example:

```bash
curl 'http://localhost:8000/api/traffic-history?window_seconds=604800&channel=11'
```

The response includes the interval, channel, contributing sessions,
coverage, aggregate totals and a bucket array. The duration is validated
between 60 and 2,592,000 seconds and channel between 11 and 26.

## Other historical views

- **Device messages, communication graph and routing topology:** extended
  time-range presets through 30 days; latest capture session remains the
  scope. Entire retained session is also selectable. Past links are
  observations, not proof of present routing.
- **Device link/routing history and network health/correlation:** the
  same duration presets with capture-session selection preserved.
  Durations are relative to the selected session's end (or latest
  observation for an active session), rather than combining topology
  across restarts. Longer windows may require manual refresh.
- **Battery detail:** selectable history durations, including all retained
  history, with normalized percentages and voltages. Stable identity
  uses ExtPANID + IEEE; legacy identity remains session-scoped. The API
  accepts optional `window_seconds` (0 means no time filter); the detail
  panel requests up to 5,000 newest matching battery events and warns
  when truncated. Existing lifetime estimates use their established
  analysis logic rather than the chart selection.
- **Alerts and live device monitoring:** continue to show current state.
  A date-filtered alarm/recovery timeline is a good future extension.

## Tables and layout

All dashboard tables share a sortable header implementation. Click a
column to sort ascending; click again for descending. Numbers and dates
sort by their underlying values, names use natural text ordering and
unknown values stay last in either direction. Compound cells use the
primary displayed measurement and a secondary measurement where
applicable; action columns use the associated device/target. Sorting
occurs before client-side pagination on the health and battery detail
tables. It operates on the API results or existing ranked/displayed
subset (for example the most active device and live recent-packet
lists), not on unreturned database rows. Dashboard panels use a common
16 px spacing, reduced to 12 px on small mobile screens.

## Potential follow-up

Historical comparisons by network/device across restart boundaries,
alert duration/recovery history, matching times of day and historical
top talkers are useful next steps. Cross-session device analytics must
use stable identity and avoid joining unrelated devices via NWK
addresses. Incremental minute/hour rollups would help scale month-long
historical queries and long retention periods.
