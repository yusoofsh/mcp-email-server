<!-- mcp-name: io.github.Wh1isper/mcp-email-server -->

# <picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Wh1isper/mcp-email-server/main/.github/assets/brand-mark-dark.png"><img src="https://raw.githubusercontent.com/Wh1isper/mcp-email-server/main/.github/assets/brand-mark-light.png" width="40" height="40" alt="" align="absmiddle"></picture> Private Email MCP

One self-hosted email MCP deployment: the original Python IMAP/SMTP engine behind
FastMCP OAuth, with a local username/password stored as an Argon2id hash.
No external identity provider is required.

```text
ChatGPT / MCP client -> HTTPS proxy -> OAuth MCP -> private stdio -> IMAP / SMTP
```

**Image:** `ghcr.io/yusoofsh/mcp-email-server:1.16.0-ys.1`, for Linux AMD64. Use the newest version tag from the releases.
The root `Dockerfile` and `deploy/compose.yaml` are the only deployment definitions.
`latest` is intentionally mutable and is rebuilt from the `main` branch. Deploy a version tag instead.

## Deploy

```bash
git clone https://github.com/yusoofsh/mcp-email-server.git
cd mcp-email-server
cp deploy/.env.example deploy/.env
# Edit the public HTTPS origin, login username and exact OAuth callback.
bash deploy/init-secrets.sh
```

Follow [the setup guide](docs/remote-oauth.md) to configure the mailbox and policies,
then start the service:

```bash
docker compose --env-file deploy/.env -f deploy/compose.yaml pull
docker compose --env-file deploy/.env -f deploy/compose.yaml up -d
```

The app binds only host loopback on port 9557. Terminate HTTPS at your reverse proxy
and preserve the public Host header and OAuth endpoint paths. Do not add a static
Bearer gate in front of OAuth discovery/login. `/mcp` itself requires OAuth tokens.

The login password and mail-provider credentials are separate. Configure mailboxes
interactively using the included engine CLI; never send credentials through chat.
The upstream mail tools, sender/recipient policies and attachment controls remain
intact. This is a single-operator service, not multi-tenant mailbox isolation.

## Email providers

Upstream setup notes for each provider preset:

- [Gmail](https://mcp-email-server.wh1isper.top/providers/#gmail)
- [iCloud](https://mcp-email-server.wh1isper.top/providers/#icloud)
- [Yahoo](https://mcp-email-server.wh1isper.top/providers/#yahoo)
- [Fastmail](https://mcp-email-server.wh1isper.top/providers/#fastmail)
- [Zoho](https://mcp-email-server.wh1isper.top/providers/#zoho)
- [Proton Mail Bridge](https://mcp-email-server.wh1isper.top/providers/#proton-mail-bridge)
- [Outlook / Microsoft 365](https://mcp-email-server.wh1isper.top/providers/#outlook-microsoft-365)
- [QQ Mail](https://mcp-email-server.wh1isper.top/providers/#qq-mail)
- [NetEase](https://mcp-email-server.wh1isper.top/providers/#netease)
- [Aliyun Mail](https://mcp-email-server.wh1isper.top/providers/#aliyun-mail)
- [Tencent Exmail](https://mcp-email-server.wh1isper.top/providers/#tencent-exmail)
- [Custom IMAP/SMTP](https://mcp-email-server.wh1isper.top/providers/#custom-imap-smtp)

## Validation and maintenance

[Publish image](https://github.com/yusoofsh/mcp-email-server/actions/workflows/main.yml)
is the sole workflow. It builds the custom OAuth image for Linux AMD64 and publishes
it to GHCR as `latest` from `main` or a manually dispatched run.

- [Deployment and migration](docs/remote-oauth.md)
- [Security design](docs/remote-design.md)
- [Mail tool contract](docs/tools.md)
- [Contributing and local engine development](CONTRIBUTING.md)

The engine and OAuth adapter use isolated dependency environments in one non-root
container; this is not a second deployment. Local engine CLI/UI and stdio remain
available for setup and development. No cloud-hosted runtime or unauthenticated
container variant is published by this fork.

Based on [Wh1isper/mcp-email-server](https://github.com/Wh1isper/mcp-email-server).
Original authorship and the [BSD-3-Clause license](LICENSE) are preserved.

## MCP Events

See [event configuration and rollout](docs/mcp-events.md).
