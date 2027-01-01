# Historical dashboard

## Tabbed dashboard

The six primary tabs and sixteen views organize the existing dashboard
without removing its data, charts, controls or the original 24 sortable
tables. The foreign device inventory adds one more.

| Main tab | View | Panels |
| --- | --- | --- |
| Overview | Overview | Compact live KPI summary, sampled recent packet activity, active incidents, coordinator incident snapshot and battery overview; drill-downs to full views |
| Traffic | Live traffic | Channel airtime and most active devices |
| Traffic | History | Packet activity and coordinator/device historical activity |
| Traffic | Top talkers & heatmaps | Historical top talkers and all three activity heatmaps |
| Traffic | Recent packets | Recent packet table |
| Networks | Health | Known networks, network health and device diagnostics, health trends and airtime correlation |
| Networks | Routing topology | Routing topology, filters, link quality and routes |
| Networks | Communication graph | Communication graph and message types |
| Devices | Battery & activity | Device monitoring, learning, battery detail and battery history |
| Devices | Device history | Link quality and route changes over time |
| Devices | Device messages | Device message, cluster and security breakdowns |
| Devices | Foreign devices | Foreign PAN source groups, IEEE evidence, reported manufacturer/model and offline vendor inference |
| Alerts | Active alerts | Automatic alert status, active/pending incidents, notification controls and recent transitions |
| Alerts | Incident history | Historical alert and recovery timeline and incident table |
| System | Capture & diagnostics | Capture status and error counters |
| System | Storage & retention | Storage, retention and disk usage |

The Overview activity chart summarizes only the bounded live packet cache
from the most recent minute of observations; it is not the full
SQLite historical aggregation. The coordinator snapshot reflects active
incidents, not a complete network health assessment. Use the other views
for the full underlying metrics.

Each tab remembers its most recently selected subview. Visited panels
remain mounted, preserving local filters, table sorting and selections
during tab changes. A full reload restores the bookmarked route but
resets in-memory controls to their defaults. Direct URLs such as
`#traffic/patterns` and older links such as `#health-trends` open the correct
view. Device drill-downs select the destination device; alert links open
the corresponding diagnostic view. Tab controls support Left/Right and
Home/End keys, and visible ECharts instances resize after navigation.

Panels mount when first opened. Hidden historical, topology and device
detail views stop their timers and abort frontend requests; a new request
refreshes them when revisited. A query already executing in SQLite may
still finish server-side. The existing base live API/WS snapshot and alert
polling remain global so connection status, alert badges and browser
notifications continue in every view. The battery monitoring snapshot is
shared between Overview and Battery & activity. The original tabbed layout requires
no DB migration or capture restart. The Foreign devices extension adds
optional packet columns and has its own upgrade steps below. No additional
Zigbee traffic is generated. The original theme and responsive layout remain, with
consistent panel gutters.

For the Foreign devices update, restart the updated single capture writer
and rebuild both API and web (`docker compose up -d --build api web`). The updated
`scripts/generate_dashboard_screenshots.py` opens individual tabs and checks
navigation, retained filter/selection state and the existing synthetic
data before taking screenshots. A full run generates 28 images, including
all six main tabs and the individual panels, and updates the README
automatically. An incomplete render leaves the checked-in images intact;
see the README screenshot status for whether they have been regenerated.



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

## Coordinator and device activity

The **Coordinator & device activity history** panel uses the same retained
capture windows and channel boundaries as historical channel traffic. Choose
Coordinator or Device, a duration (1 minute to 30 days), optionally a known
coordinator by ExtPANID, and a name/address search. Click a name to show its
chart or select checkboxes to compare up to five entities. The list records
observed frames, observed session count and last observed time; a known
mapped-but-silent entity has zero observed frames and an unknown last observed
timestamp. Searches and the coordinator filter apply before the API result
limit.

Coordinator counts are one eligible captured frame per identified ExtPANID.
Foreign/unresolved/ambiguous frames and explicitly bad-FCS, truncated or
malformed frames are outside attribution. Device charts count logical NWK
source/destination appearances; in the absence of a NWK endpoint the
corresponding short MAC endpoint is used. A frame involving the same
source and destination is counted once in involved frames, but once in
each direction. These observations do not prove physical transmission,
successful reception, unique messages, or device availability. Retransmitted
frames remain visible.

The capture writer adds two nullable activity identity fields to existing
`packets` tables and freezes an IEEE inventory snapshot for each new capture
session. New packets use ExtPANID + IEEE if the exact capture-time inventory
maps an unambiguous endpoint and the observed IEEE (if present) agrees.
Conflicting or invalid endpoints are excluded. Without a verified mapping,
the key is session + ExtPANID + PAN + NWK. Previously retained packets have
NULL activity identity fields and use the same session-local fallback. They
are not retroactively matched to a current address or device name.
A stable device chart shows gaps in older or unmapped sessions; coverage
of a mapped session is a proxy for observation, not proof the mapping
remained correct or the receiver was working. Legacy rows may mix devices
that reused an address within one capture. A mapped but silent device may
appear separately from legacy address rows. Session inventory snapshots are
removed when retention removes the corresponding capture session.

API examples:
```bash
curl 'http://localhost:8000/api/activity-history?scope=coordinator&window_seconds=604800&channel=11'
curl 'http://localhost:8000/api/activity-history?scope=device&window_seconds=86400&network_id=00124b0000000001&keys=00124b0000000001:00158d0000000011'
```
Parameters: `scope` coordinator/device, `window_seconds` 60–2592000,
`channel` (optional: latest channel), `network_id` (16-hex ExtPANID),
`keys` (up to five comma-separated entity keys), `search`, `limit`
(1–1000), and `offset`. The response contains coordinator options,
matching entities, per-entity bucket series, channel coverage, total
captured and unattributed counts. The frontend sorts before paginating
the loaded results. More than 1,000 matches use additional result pages.
Coordinator ranges up to 1 h and device ranges up to 15 min refresh
once per minute; longer ranges are selected/refreshed manually. Long raw
packet scans can be expensive; incremental rollups remain a future option.

## Alert and recovery timeline

The **Alert & recovery timeline** reads the existing separate alert
SQLite database. The selectable history window is 1 minute to a year
and can be filtered by scope, coordinator, metric, outcome and search.
The chart counts actual persisted incident opening/recovery/administrative
closing times per bucket. Incident lifetime bars are clipped to the
selected interval and show up to 12 newest matching incidents on the
current result page. The sortable incident table includes ID, scope,
issue, raised/ended timestamps, duration and outcome. Incidents that started
before the window but overlap it are included, without incorrectly
counting their old opening as a new alert. Don’t conflate an administrative
closure (capture restart, configuration change, monitoring disabled) with a
threshold-confirmed recovery. An open incident remains open even if its
evidence becomes unavailable; a quiet chart does not imply continuous
alert monitoring.

Example:
```bash
curl 'http://localhost:8000/api/alert-history?window_seconds=604800&scope=device&outcome=recovered'
```
Parameters: `window_seconds` (60–31536000), `scope`
(`all`, `channel`, `network`, `device`), `metric`, `outcome`
(`all`, `active`, `recovered`, `closed`), `network_id`, `search`,
`limit` and `offset`. Event buckets and totals describe all matching
incidents, independent of the result page. The existing active alert
panel, monitor state, MQTT behavior and incident retention are unchanged.
No retrospective alert calculation, new alarm or MQTT publication is
triggered by a history query.

## Upgrade notes

Keep the existing `data/` and private configuration. Rebuild API and web
services; also restart the capture writer with the updated backend so it
can apply the additive packet schema migration and freeze the new identity
snapshots. The read-only API can read a pre-migration capture database.
Existing packet and alert history is preserved, and all capture remains
passive. Back up the database before upgrading.

## Historical top talkers and activity heatmaps

The **Historical top talkers & activity patterns** panel complements the
coordinator/device activity time series. Choose a rolling time range
from 1 minute to 30 days, a captured channel and, optionally, a coordinator
(ExtPANID). The history query uses retained SQLite packet rows, including
earlier capture sessions, and works when PCAP output is disabled. Change a
filter or click Refresh history to run the query; there is no background
polling of this potentially expensive raw-packet aggregation.

Top talkers can be ranked by recorded frames, recorded bytes or estimated
PHY airtime, with the top 10, 25, 50 or 100 returned. The first ten are
shown as bars; the table sorts all loaded rows by every column. Frame share
uses the entire selected scope as its denominator, not only the top N.
Attributed, unattributed and total frame counts are separate.

- **Logical message source**: NWK source, falling back to short MAC source
  when appropriate. New stable ExtPANID + IEEE keys merge across sessions;
  old/unresolved keys are session-local. Forwarded frames count toward
  the logical origin rather than the relay.
- **Physical MAC transmitter**: recorded short MAC source, scoped by
  capture session, ExtPANID and PAN; this distinguishes relay transmissions
  from original NWK sources. MAC identities are not merged across restarts
  or guessed from the logical source IEEE. Frozen per-session labels are
  shown when available. Frames without a valid short transmitter are
  unattributed, including MAC ACKs without source addresses.

Explicitly bad FCS, malformed and truncated frames are excluded from
talker attribution. Repeated captured frames and retransmissions count;
these are not unique application-message counts. Bytes and airtime use
available lengths (estimated 2.4 GHz PHY time: (recorded bytes + six
PHY overhead bytes) × 32 microseconds for each frame). A zero length
coverage gives unknown bytes/airtime; partial coverage gives a lower
bound, not an actual channel occupancy measurement.

The three calendar heatmaps share the range, channel and coordinator
filters:

- **Day of week × hour of day** (Monday–Sunday × local hours 00–23).
- **Hour of day** across all selected days.
- **Day of week** across all selected weeks.

By default, each cell shows recorded frames / covered hour, with
alternative absolute recorded-frame counts and coverage percentages.
Hover over a cell for exact counts, requested and recorded session
duration and overlap information. Cells with no requested or observed
duration show unavailable rather than an invented zero count; an actually
covered interval with zero packets can show 0. Coverage (%) compares the
declared capture-session union to requested civil duration for that cell.
The normalized marginal rates are weighted by covered duration, not
averages of per-cell rates. Overlapping capture sessions may count the
same radio frame twice: normalized rates are withheld for affected cells,
while raw counts are still available. Channel session coverage is a proxy
and cannot prove lossless reception. All-channel heatmaps include foreign,
invalid and unattributed observed frames; coordinator heatmaps only count
eligible frames assigned to that ExtPANID. Heatmaps are independent of
the talker ranking mode, metric and result limit.

The heatmap time zone defaults to the browser's IANA zone, and can be
changed to e.g. UTC or Europe/Vienna. Timestamps are partitioned by actual
local civil hour: the spring-forward skipped hour has no requested
duration that day; both fall-back occurrences belong to the same cell.
The combined and marginal views use individually labelled color scales.

Example:

```bash
curl 'http://localhost:8000/api/traffic-patterns?window_seconds=604800&channel=11&attribution=source&rank_by=packets&limit=25&timezone=Europe%2FVienna'
```

Parameters: `window_seconds` 60–2592000; optional `channel` (defaults to
latest), optional `network_id` (16 lowercase hex ExtPANID); `attribution`
(`source` or `mac`); `rank_by` (`packets`, `bytes` or `airtime`);
`limit` (1–100); `timezone` (valid IANA zone, default UTC). The response
contains ranking rows and counts, `calendar.cells` (168 cells),
`calendar.hours` (24), `calendar.weekdays` (7), and `calendar.total`
with counts, coverage and normalized rate. The API container includes
tzdata; on a direct Linux installation install OS timezone data if needed.
No new migration or additional capture traffic is required. Long time
ranges can be expensive in busy networks; start with 24 hours and expand
as needed. Existing dashboard screenshots are from previous versions;
the latest panel has build and regression validation but has not been
rendered in a deployed browser here.

## Foreign device observations

The **Devices → Foreign devices** view aggregates valid source
observations from retained packets on the selected channel and time range.
The underlying definition of foreign is the capture's frozen map of PAN
IDs, not a security judgment or a claim that the source is Zigbee-certified.
An unknown short address within a known PAN is not counted as foreign.
The same short address on different PANs, channels or capture sessions
remains independent. A reused short address within one session is only
an observed address group; multiple EUI values or multiple advertised
ExtPANIDs suppress identity/manufacturer assignment. Broadcast, reserved,
source-less and explicitly bad-FCS/malformed/truncated frames are excluded.
IEEE-only sources are kept separately, never guessed into short-address
rows. Forwarded NWK sources are not assigned a relay's MAC EUI or LQI.

The capture writer adds five nullable columns to the existing packet table:
`foreign_src_ieee`, `foreign_ieee_evidence`, `foreign_manufacturer`,
`foreign_model`, and `foreign_beacon_epid`. The latter four preserve
evidence/provenance, not raw payloads or keys. Old schema reads yield
short-address groups with unknown additional evidence. Retention uses
the existing packet pruning, and no new persistent device population or
alert rules are created for foreign devices.

Manufacturer/model values require a decoded standard Basic Report
Attributes or Read Attributes Response, correct direction, coherent
attribute/type/string lists, and successful status for read responses.
The Wireshark field references for [ZCL strings](https://www.wireshark.org/docs/dfref/z/zbee_zcl.html)
and [NWK extended sources and beacons](https://www.wireshark.org/docs/dfref/z/zbee_nwk.html)
list these fields in Wireshark 4.2. Flattened EK fields may not expose
enough evidence to decode particular captures. A security nonce source is
only used as a lower-confidence hint in a direct, matching NWK/MAC
sender frame with explicit NWK security and one extended-nonce flag.
It is not proof of authenticity. A forwarded router's nonce is not
assigned to the logical NWK origin. Dissector-resolved NWK EUI is labeled
separately. Bad or conflicting evidence stays unknown.

The optional local Wireshark manufacturer listing is created using
`tshark -G manuf > config/ieee_manufacturers.txt` (see
[Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html_chunked/ChAppFilesConfigurationSection.html)).
The API uses the longest /24, /28 or /36 prefix; local or group addresses
are not looked up. A prefix assignee is not necessarily the device brand,
so reported manufacturer, model and vendor remain separate fields.

```bash
curl 'http://localhost:8000/api/foreign-devices?channel=11&window_seconds=86400'
curl 'http://localhost:8000/api/foreign-devices?channel=11&window_seconds=3600&pan_id=32001&search=demo'
```

Parameters: range 60–2,592,000 seconds, optional channel (11–26; defaults
to latest), optional numeric PAN ID (0–65534), search up to 128 characters,
limit (1–1000) and offset. Counts are source appearances, including
repeated captures/retransmissions, and not distinct retail devices.
Results include first/last seen, direct LQI and samples, IEEE provenance,
reported manufacturer and model, inferred vendor and advertised network
ID, and selected-channel capture-session coverage. The frontend sorts
all loaded rows and pauses polling when hidden; long ranges are queried
only on selection, tab entry, or manual refresh. A history query can
scan many retained packet rows, so start with short windows.
