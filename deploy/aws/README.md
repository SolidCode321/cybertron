# Deploy the CyberTron console on AWS

One EC2 instance (Ubuntu 24.04) running the whole console with Docker Compose:
Postgres, Redis, FastAPI API, scoring worker and Caddy (automatic HTTPS via Let's Encrypt).
Everything is created by one CloudFormation template:
[`cybertron-console.yaml`](cybertron-console.yaml).

| Created | Why |
|---|---|
| Security group (80/tcp, 443/tcp, 443/udp, **no SSH**) | Web + ACME challenge + HTTP/3 |
| IAM role + instance profile (`AmazonSSMManagedInstanceCore`) | Shell access via SSM Session Manager, no key pairs |
| Elastic IP + association | Stable address; free hostname `a-b-c-d.sslip.io` |
| EC2 instance (IMDSv2 only, encrypted gp3 root) | Runs [`deploy/bootstrap.sh`](../bootstrap.sh) at first boot |

## Option A: AWS CloudShell (recommended, one command)

1. Sign in to the AWS Console, choose a region (e.g. *Europe (Paris) eu-west-3*), open
   **CloudShell** (the `>_` icon in the top bar).
2. Run:

   ```bash
   git clone https://github.com/SolidCode321/cybertron.git && cd cybertron
   ./deploy/aws/deploy.sh
   # options: --region eu-west-3 --domain console.example.com --instance-type t3.medium --stack cybertron
   ```

3. The script prints the outputs. Wait **~5–8 minutes** for the first boot (Docker install +
   image build), then open `ConsoleUrl` (e.g. `https://13-37-1-2.sslip.io`), register, and
   click **Add device**.

## Option B: Console upload (no terminal)

1. Download [`cybertron-console.yaml`](cybertron-console.yaml).
2. AWS Console → **CloudFormation** → *Create stack* → *With new resources* →
   *Upload a template file* → select the file → *Next*.
3. Stack name `cybertron`; keep the defaults (or set `DomainName` / `InstanceType`) → *Next*.
   **Recommended:** fill `ImageId` with the current Ubuntu 24.04 AMI so the server is never
   replaced by a later stack update (Option A does this for you). Find it in CloudShell with
   `aws ssm get-parameter --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id --query Parameter.Value --output text`.
4. On the last page tick **"I acknowledge that AWS CloudFormation might create IAM
   resources"** → *Submit*.
5. When the stack reaches `CREATE_COMPLETE`, open the **Outputs** tab → `ConsoleUrl`
   (allow ~5–8 minutes for first boot).

## Cost estimate (on-demand, eu-west-3 / us-east-1, approximate)

| Item | Monthly |
|---|---|
| t3.small (2 vCPU, 2 GiB) | ~$15–17 |
| 30 GiB gp3 volume | ~$2.5 |
| Public IPv4 / Elastic IP (charged per hour while allocated) | ~$3.6 |
| **Total** | **~$20–23 / month** |

`t3.medium` roughly doubles the instance cost. Delete the stack when you are done (see
*Teardown*) — a stopped instance still pays for the volume and Elastic IP.

## Custom domain

Deploy with `--domain console.example.com` (or the `DomainName` parameter), then create a DNS
**A record** `console.example.com → PublicIp` (shown in outputs / `DnsHint`). Caddy obtains the
certificate as soon as the name resolves. Without a domain, `<ip-with-dashes>.sslip.io` is
used: sslip.io is a public wildcard DNS service that resolves that name to the IP itself.

**Caveat:** Let's Encrypt rate-limits certificates per registered domain, and `sslip.io` is
shared by everyone. Issuance usually works, but if it fails (`docker compose logs web` shows
`rateLimited`), use your own domain.

**Changing the domain later:** the bootstrap only runs on first boot, so updating the
`DomainName` parameter alone does not move the console. Instead, on the server edit
`SITE_ADDRESS` and `PUBLIC_URL` in `/opt/cybertron-console/deploy/.env`, then run
`cd /opt/cybertron-console/deploy && sudo docker compose up -d`. Already-enrolled agents keep
the old URL in `/etc/cybertron/agent.json` — update `console_url` there and restart them.

## What a stack update does (and does not) do

The server is never replaced by routine updates, so your data stays put:
- `deploy.sh` pins the Ubuntu AMI on first deploy, and on updates sends only the flags you pass.
- Changing `InstanceType` stops and starts the same server (a minute of downtime, data kept).
- Only an explicit `ImageId` change (or deleting the stack) replaces/removes the server —
  take a `pg_dump` backup first (see *Backups*).

## Shell access, logs and updates

```bash
aws ssm start-session --target <InstanceId>          # = SsmConnectCommand output
sudo tail -f /var/log/cybertron-bootstrap.log         # first-boot progress
cd /opt/cybertron-console/deploy && sudo docker compose ps
sudo docker compose logs -f --tail=100 api worker web
```

Update to the latest code on `main` (keeps data and secrets in `deploy/.env`):

```bash
sudo /opt/cybertron-console/deploy/bootstrap.sh
```

## Backups

```bash
cd /opt/cybertron-console/deploy
sudo docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' \
  > ~/cybertron-$(date +%F).dump
# restore:
sudo docker compose exec -T postgres sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean' \
  < ~/cybertron-YYYY-MM-DD.dump
```

Copy the dump off the host (e.g. `aws s3 cp`, which needs an extra S3 permission on the role),
or take an EBS snapshot of the volume from the EC2 console.

## Teardown

```bash
./deploy/aws/deploy.sh --destroy          # or: CloudFormation → stack → Delete
```

This deletes the instance, its volume (all data), the Elastic IP, role and security group.

## Security notes

- No SSH port, no key pair: administration only through SSM (IAM-authenticated, audited).
- IMDSv2 enforced; root volume encrypted; Postgres/Redis are not exposed outside Docker.
- Secrets (`SECRET_KEY`, `POSTGRES_PASSWORD`) are generated on the host by `gen-env.sh` and
  never leave it. After creating your account you can set `ALLOW_REGISTRATION=false` in
  `/opt/cybertron-console/deploy/.env` and run `sudo docker compose up -d`.
