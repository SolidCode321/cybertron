# CyberTron — frontend (console dashboard)

React 18 + Vite single-page app for the CyberTron cloud console. It talks only to the
REST API described in [`../docs/CONTRACT.md`](../docs/CONTRACT.md) under `/api/v1`.

Designed for **non-technical home users** (Phase 1c): calm, friendly, plain language, no
emoji, detection-only wording ("Always warn me" / "This is fine", never "Block"). Design
tokens (colour, type, spacing, radii, shadows, motion) are CSS custom properties at the top
of `src/styles.css`; light/dark follows `prefers-color-scheme`. Font: Inter, self-hosted via
`@fontsource-variable/inter` (no third-party requests).

## Develop

Requires Node 20+. Start the console API on `http://localhost:8000` first (see `../console`
or `../deploy`), then:

```bash
npm install
npm run dev        # http://localhost:5173
```

The Vite dev server proxies `/api`, `/install.sh` and `/downloads` to `http://localhost:8000`
(override with `CONSOLE_URL=http://host:port npm run dev`).

## Build

```bash
npm ci
npm run build      # static output in dist/
npm run preview    # serve dist/ locally
```

In production, Caddy serves `dist/` with an SPA fallback to `index.html` and reverse-proxies
the API paths (see `../deploy`).

## Structure

```
src/
  main.jsx            entry (loads Inter + styles)
  App.jsx             auth gate, shell, hash routing (#/home, #/devices, #/warnings, #/activity, #/rules;
                      old #/overview, #/alerts, #/flows still work)
  copy.js             EVERY user-facing string (functions for templated ones) — add French here
  people.js           name resolver: IP -> "Alex's laptop" / "your CyberTron server" /
                      "a device on your network" / "an outside computer"; device icon guess
  alerts.js           alert -> plain headline / explanation / what-to-do (uses `kind`, falls back to reason)
  data.jsx            shared polled data: agents, alerts, console-info (+ the resolver)
  api.js              fetch wrapper: JWT, auto-logout on 401, plain-language errors (raw detail kept on err.detail)
  usePoll.js          load + auto-refresh (paused while the tab is hidden)
  format.js           time / bytes / percent / tier / kind fallback / friendly service names
  icons.jsx           one inline-SVG line icon set (<Icon name="shield" />)
  views/              Login, Home, Devices, Warnings, Activity, Rules
  components/         Nav (+ account menu), Modal (native <dialog>), ConfirmDialog, PromoteDialog,
                      EnrollDialog, AlertItem, DeviceCard, Chips, Switch, CopyButton, Status, Logo
  styles.css          design tokens + all styles
```

## Pages

- **Home** — one "Am I safe?" status (green / amber / red), device tiles, "See the numbers",
  and "How CyberTron protects you" (three layers + model status/metrics from `GET /model`).
- **Warnings** — one-line headline per alert; *Always warn me* / *This is fine* open a dialog
  that asks who (src/dst → `field`) and where (`scope` all/device), explains the result, and
  asks for extra confirmation before warning about your own device or server. Details show a
  plain explanation, what to do, and a technical-details disclosure.
- **Activity** — readable connection rows; "Show technical details" reveals the classic table.
- **Your rules** — rules as sentences, on/off, delete, "Add a rule" dialog, built-in rules (read-only).
- **Devices** — device cards with details, 3-step "Add a device" guide, "Stop protecting".
