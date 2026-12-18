# CyberTron — Operator (admin) guide

What you, as the person running CyberTron, can see and do about the people using it.
Console: https://cybertron-home.duckdns.org

## 1. Become an admin (once)
Sign up normally and confirm your email first, then on the server:

```bash
ssh -i ~/.ssh/cybertron.pem ubuntu@3.106.46.241
cd /opt/cybertron-console/deploy && sudo docker compose exec api python -m app.admin promote you@example.com
```
Alternative: add your address to `ADMIN_EMAILS=` in `deploy/.env` (applied at your next sign-in,
only for a verified address). An **Admin** item then appears in the sidebar (`#/admin`).

## 2. What the Admin page shows
One row per household (a household = an owner account plus the family members they invited):

| Column | Meaning |
|---|---|
| Owner email | The account that owns the household |
| Plan | Free / Home / Family |
| Devices | Devices enrolled in that household |
| Members | People invited into it (besides the owner) |
| Connections (24 h) | Connection summaries received in the last 24 hours — a rough "is it in use" signal |
| Created | When the account was made |
| Status | Active or disabled |

There is a search box to find a household by email.

## 3. What you can change
- **Plan** — move a household between Free, Home and Family (limits on devices, history,
  members, webhooks). Careful: moving down to Free deletes history older than 7 days at the
  next hourly clean-up, and it cannot be undone.
- **Disable / enable** — a disabled owner cannot sign in, their sessions stop, and their
  devices' reports are refused. Members of that household lose access too. Enabling reverses it.

Every admin change is written to that household's activity log (`plan_changed`,
`account_disabled`, `account_enabled`) with your account as the actor.

## 4. What you deliberately cannot see
Strict tenant isolation: the admin view shows **counts only**. You cannot open another
household's warnings, devices, connections, rules or activity log from the dashboard. This
protects your customers' privacy and is part of the security design.

## 5. Other monitoring tools
- **Status page** — `https://cybertron-home.duckdns.org/#/status` (public): API, database,
  queue, worker and detection model health.
- **Each household's activity log** — owners and household admins see sign-ins, failed
  sign-ins, device, rule, member and webhook changes in *Settings → Activity log*.
- **Server logs** (on the server, in `/opt/cybertron-console/deploy`):
  `sudo docker compose logs -f api worker` — requests, errors, emails (logged until SMTP is set).
- **Backups** — daily at 03:00 in `/var/backups/cybertron` on the server.

## 6. Not built yet
No global sign-up chart, no revenue/billing view (plans are a showcase, no payments), no
"view as user", no bulk email to customers.
