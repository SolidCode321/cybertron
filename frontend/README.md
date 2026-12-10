# CyberTron — frontend (console dashboard)

React 18 + Vite single-page app for the CyberTron cloud console. It talks only to the
REST API described in [`../docs/CONTRACT.md`](../docs/CONTRACT.md) under `/api/v1`.

> **Styling is intentionally minimal.** This is the Phase 1a functional console. The full
> visual design pass happens in Phase 1c. All colours, spacing and radii are CSS custom
> properties at the top of `src/styles.css` so they can be re-themed without touching
> components. Light/dark follows `prefers-color-scheme`.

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
  main.jsx            entry
  App.jsx             auth gate, top bar, hash-based view switching (#/overview, #/devices, …)
  api.js              fetch wrapper: JWT in localStorage, auto-logout on 401, FastAPI `detail` errors
  usePoll.js          load + auto-refresh hook (10 s on Overview/Flows/Alerts, paused when tab hidden)
  format.js           bytes / time / protocol helpers
  views/              Login, Overview, Devices (+ enrollment modal), Flows, Alerts
  components/         Modal (native <dialog>), Badge, status helpers
  styles.css          design tokens + minimal styles
```
