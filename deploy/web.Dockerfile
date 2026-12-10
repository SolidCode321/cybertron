# Public entry point: Caddy (auto-HTTPS) serving the React build and proxying the API.
# Build context = repo root.

# ---- Stage 1: build the React (Vite) dashboard ----
FROM node:22-alpine AS frontend
WORKDIR /app
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---- Stage 2: Caddy ----
FROM caddy:2.8.4-alpine
COPY deploy/Caddyfile /etc/caddy/Caddyfile
COPY --from=frontend /app/dist /srv/www
RUN caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
