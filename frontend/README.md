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

The UI uses HTTP endpoints `/api/status`, `/api/networks`, `/api/devices`, and `/api/packets`, plus the `/ws/live` WebSocket. REST summaries refresh every five seconds; packet events are appended live from the WebSocket. The browser reconnects with exponential backoff and refreshes the REST state periodically.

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
