> Production: run Docker Compose from the project root; see the production section of the root README. The compiled dashboard uses same-origin REST and WebSocket URLs. Vite development remains unchanged.

# Zigbee Monitor browser UI

React + TypeScript + Vite + Apache ECharts frontend for the existing FastAPI dashboard API.

## Requirements

- Node.js 18+ and npm
- The Zigbee Monitor API running (default `http://127.0.0.1:8000`)
- The capture supervisor continues running separately as before

## Install and start

```bash
cd frontend
npm install
npm run dev
```

Open the URL printed by Vite (normally `http://127.0.0.1:5173`).

The UI uses HTTP endpoints `/api/status`, `/api/networks`, `/api/devices`, `/api/packets`, `/api/airtime`, and `/api/device-messages`, and `/api/communication`, plus the `/ws/live` WebSocket. REST summaries refresh every five seconds; packet events are appended live from the WebSocket. The browser reconnects with exponential backoff and refreshes the REST state periodically.

## API on another host

Create `frontend/.env.local`:

```bash
VITE_API_BASE=http://192.168.1.20:8000
```

Use the actual trusted-LAN address of the machine running FastAPI. Restart Vite after changing the environment file. The API currently has no authentication or TLS; do not expose it directly to the public internet.

## Production build

```bash
npm run build
npm run preview
```

The static production bundle is written to `frontend/dist/`. Configure your web server to serve that directory. If hosting the frontend on a different origin, the API's current permissive CORS configuration allows GET requests; WebSocket connectivity must also be allowed by your network/proxy.

## Dashboard interpretation

- Device `packet_count` is the sum of source and destination endpoint appearances, not a count of unique packets.
- `expert` counts packets with expert information, which can include informational notes and warnings.
- `fcs_status_present` means an FCS status value was recorded; it does not count invalid checksums.
- Capture drops and separate valid/invalid/unavailable FCS totals are not currently provided by the API. The UI does not invent these values.
- The activity chart summarizes the recent packet sample held in the browser, not a complete historical time-series query.

## Device message details

Click a device in Most active devices or use the selector in the new full-width
panel. Choose a time range or the entire latest capture session, filter by
direction and message/cluster, and inspect counts, source-attributed airtime,
cluster distribution, frames/s and security evidence. The panel refreshes every
five seconds. A capture restart with the upgraded analyzer is needed for
classification of new packets; older rows remain preserved but unclassified.

## Device communication graph

The full-width graph groups devices by EPID/PAN and displays directional
connections, weighted by captured frame counts. The default view shows the
30 busiest links from the last five minutes. Choose a network, focus endpoint,
message type, minimum link count, maximum number of links, time range and
broadcast inclusion. Arrows label the observed frame count and dominant
command; select counts-only or hidden labels to reduce clutter.

Click a node to focus its connections, an arrow or table row to inspect
counts by message type and cluster, and Source/Destination details to open
the per-device panel. Zoom and pan the graph and reset the view when needed.
The graph refreshes every five seconds using `/api/communication`; the
existing API needs to be restarted after upgrading. No second capture process
is needed.

Separate broadcast groups do not imply delivery to every device. Logical
NWK or MAC-only connections are not physical mesh routes. Unassigned and
explicit bad-FCS frames are reported in the panel, not invented as links.

## Zigbee routing topology

The **Zigbee routing topology** panel retrieves `/api/topology` every ten
seconds and displays directly observed unicast MAC hops as solid links and
Link Status-only neighbor pairs as dashed lines. This is separate from the
logical source/destination communication graph. Click a link for direction
counts, forwarding observations, sniffer LQI and the latest reported neighbor
costs. Source-route and Route Record metadata are displayed in a separate
table, not turned into fictitious observed links. The default window is 15
minutes, with network, endpoint and evidence filters and a bounded graph size.

Restart the upgraded capture supervisor to collect decoded route metadata and
snapshot device names. Historical captures still support observed MAC hops,
but might lack additional routing fields. No additional capture process or
active network probing is required. The passive graph cannot reconstruct all
internal routing tables or prove delivery; its layout is not geographic.

### Device types and link quality

Topology node shapes represent coordinator, router, end device and unknown.
Network colors remain on the nodes; tooltips and link details show the evidence
for each classification. With the optional exported `.types.tsv` companion
map, device types are snapshotted at capture startup. Decoded node descriptors,
neighbor reports and actual forwarding provide additional evidence.

Choose a link-color mode: Auto (reported neighbor LQI when present, otherwise
router-reported cost), Reported link cost, Reported neighbor LQI, Sniffer LQI,
or Network colors. Quality colors use the worst available direction and an
asterisk marks single-direction coverage. Unknown measurements stay gray;
sniffer LQI is not treated as actual device-to-device quality. The link table
and selected-link panel show directional costs/LQI and source details. See the
root README for export and upgrade commands.

### Separate network charts and filters

The default topology display is **Separate coordinators** with independent
graph viewports and a separate link limit per EPID/PAN. Select one coordinator
in the Network selector or switch to Combined topology. Device type filtering
keeps connected peers by default; Both endpoints match selects only links with
two matching endpoints. Link quality filtering uses the same good/moderate/
poor/unknown bands as the selected quality metric, before limiting the links.
The source-route table is not filtered by link quality. The updated exporter
can place ioBroker's assigned name and model on separate node-label lines;
the full label remains available in tooltips and link details. See the root
README for the optional objects database export.

### Per-device history

Below routing topology, select the capture session, a device and the time
window. The panel includes a peer-activity chart, directional reported and
sniffer LQI graphs, reported link-cost history, a routing-change frequency
chart and a before/after transition table. Select a physical/reporting peer
to inspect directional quality, and zoom the time axes independently.
The topology inspector's Device A/B link history buttons open the selected
pair directly. Device message details also links to history.
History is based on existing SQLite data and refreshes the latest capture;
older capture sessions are viewed separately. Measurements are not
interpolated and routing observations are not proof of routing-table changes.
See the root README for the API, precise comparison rules and limitations.

### Network health overview

The new top-level panel compares coordinator networks and highlights devices
with poor reported links, frequent observed route changes, or an elevated
suspected MAC repeat rate. Filter by capture session, coordinator, time,
reported-quality mode, status/evidence or device name. Summary and coordinator
cards act as filters. Adjustable thresholds, sample coverage, sorting and
pagination help prioritize investigations. Click History to open device
link/routing history in the selected capture session and window.

The retry detector requires MAC sequence/ACK-request/type and a validated FCS
fingerprint, so restart the upgraded capture supervisor to record these.
Old capture sessions show N/A for retries. Missing evidence is explicitly
limited, not healthy. See the root README for threshold semantics,
calculation rules, API and limitations.

## Network health timeline

The Network health overview includes synchronized retransmission-rate,
routing-change and poor-reported-link charts. Compare coordinator networks
or choose one/two devices under Trend scope and Compare with. Choose a
capture session, time range, reported quality metric and bucket resolution;
the chart and overview use the same read-only API snapshot. The device
diagnostics table provides a Trend shortcut. Hover for counts, drag the
shared slider to zoom all three plots, or choose Reset zoom.

Hollow retry markers mean insufficient eligible samples; gaps mean missing
measurements/comparisons. Solid routing lines are observed hop transitions,
dashed routing lines are advertised paths. Coordinator repeat rates are
weighted by eligible frames and coordinator route totals sum per-device
transitions, not unique repairs. Old captures without retry identifiers
cannot reconstruct those rates. No capture restart is required when
upgrading from the health overview; restart the API and frontend.

## Historical channel airtime and health correlation

The health history has an aligned captured-airtime plot above the three
health plots. White shows all captured airtime, gray shows unassigned network
airtime, and each selected network/device has a colored contribution.
Historical device airtime is the actual physical short MAC transmitter.
The comparison section displays an interactive scatter plot, per-scope
Pearson correlations and denominator-weighted low/high utilization rates.
Choose total, other or own captured airtime, a health metric, a threshold
and a minimum route-comparison sample. Partial or unusable buckets are
excluded from correlation, while the graphs retain available observations.
Correlation is descriptive, not a causal diagnosis. No new dependencies
are required; run the isolated statistics tests with
`node --test tests/healthCorrelation.test.cjs` after installing the frontend.

## Automatic network alerts

The leading alert panel polls /api/alerts independently of history filters.
It displays persisted active incidents, pending breaches and closed/recovered
history, with filtering by scope and metric. Expand Alert configuration to
inspect current rule thresholds and the server-side JSON file path. Edit the
file on the API host; the browser API deliberately stays read-only.
Browser notifications are opt-in and work for new incident IDs while a
permitted dashboard tab is open. The API logs alerts and stores them even
without a connected browser. Inactive/missing evidence is not a recovery.

## MQTT alert delivery

The Automatic network alerts panel also reports the MQTT publisher's
connection state, topic prefix, queued events, other-destination pending
events, delivery errors and timestamp of the most recently delivered
event. Enable MQTT on the backend using config/mqtt.example.json as a
template for the ignored config/mqtt.json; configure credentials via the
API process environment. MQTT is optional, requires Paho MQTT, and settings
take effect on API restart. No browser connection is required to send
alerts. See the main README for topics, delivery semantics and ioBroker
integration details.
