<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Docker, nginx, Apache and Nginx Proxy Manager

The `apps` module knows these four in depth. It finds them on the host and in
running containers, reads their effective configuration and checks it. Scan
just one of them with [`vetctl scan nginx`](targeted-scans.md).

All checks only read. To look inside containers vetctl uses the Docker API to
read files and to run the software's own read-only config dump
(`nginx -T`, `apachectl -S`).

## Docker

**Daemon**

- `daemon.json`: user namespace remapping, `live-restore`, `no-new-privileges`,
  inter-container communication, log size limits
- Docker API exposed over TCP without TLS (critical)
- permissions of `/var/run/docker.sock` and who is in the `docker` group

**Containers**

| Check | Severity |
|-------|----------|
| privileged container | critical |
| added capabilities such as `SYS_ADMIN`, `NET_ADMIN` or `ALL` | high |
| host network, PID or IPC namespace | medium to high |
| `docker.sock` mounted into the container | high |
| sensitive host paths mounted read-write (`/`, `/etc`, `/root`, `/proc`) | high |
| image older than 180 days | medium |
| runs as root, `:latest` tag, no restart policy, no memory limit | low |

Some containers need these on purpose (Portainer, Traefik, monitoring
agents). Allow them by name:

```toml
[apps.docker]
allow_privileged   = ["netdata"]
allow_socket_mount = ["portainer", "traefik"]
allow_host_network = ["netdata"]
allow_root         = ["nginx-proxy-manager"]
```

Published ports that bypass ufw or firewalld are reported by the
[`surface`](modules.md#surface) module. Package vulnerabilities inside images
need `--docker-deep`.

## nginx

vetctl reads the full effective configuration with `nginx -T`, on the host and
in every nginx, OpenResty or NPM container, and parses it (includes are
followed, findings point to the file and line).

| Check | Severity |
|-------|----------|
| certificate expired | critical |
| `ssl_protocols` allows SSLv3, TLS 1.0 or 1.1 | high |
| weak `ssl_ciphers` (RC4, DES, 3DES, MD5, NULL, EXPORT) | high |
| certificate expires within 21 days | high |
| `server_tokens` on (version disclosed) | medium |
| TLS server without `Strict-Transport-Security` | medium |
| `autoindex on` | medium |
| `stub_status` without access restriction | medium |
| nginx version past end of life | medium |
| missing headers from `apps.nginx.require_headers` | low |
| no `default_server` catch-all | low |
| `proxy_pass` to a remote upstream over plain HTTP | low |

```toml
[apps.nginx]
containers      = true
require_headers = ["Strict-Transport-Security", "X-Content-Type-Options"]
ignore_servers  = ["internal.example.lan"]
```

## Apache

vetctl runs `apachectl -S` and `-M` (or `apache2ctl`, `httpd`) and follows the
configuration tree including `Include` and `IncludeOptional`.

| Check | Severity |
|-------|----------|
| `SSLProtocol` allows SSLv3, TLS 1.0 or 1.1 | high |
| weak `SSLCipherSuite` | high |
| `ServerTokens` not `Prod` | medium |
| `TraceEnable` not `Off` | medium |
| `Options Indexes` | medium |
| `server-status` or `server-info` without `Require` restriction | medium |
| HTTPS virtual host without HSTS | medium |
| certificate expiry | critical to high |
| `ServerSignature On`, `AllowOverride All` on `/` | low |

## Nginx Proxy Manager

vetctl recognises the `jc21/nginx-proxy-manager` container (any registry or
tag) and checks it from the outside and from the configuration NPM generates.

| Check | Severity |
|-------|----------|
| Let's Encrypt certificate expired | critical |
| admin UI (port 81) published on all interfaces | high |
| certificate expires within 14 days (NPM renews automatically, so this means renewal is failing) | high |
| image tag `latest` or image older than 90 days | medium |
| proxy host without SSL, or SSL without "Force SSL" | medium |
| admin-looking host (`admin`, `portainer`, `proxmox`, `grafana`, ...) without an access list | medium |
| proxy host without HSTS or "Block Common Exploits" | low |

The generated nginx configuration is also checked like any [nginx](#nginx).

Keep the admin UI private by publishing it on localhost only:

```yaml title="docker-compose.yml"
services:
  npm:
    image: jc21/nginx-proxy-manager:2.12.1
    ports:
      - "80:80"
      - "443:443"
      - "127.0.0.1:81:81"   # admin UI, reach it via SSH tunnel or VPN
```

If the admin UI is meant to be public behind other protection:

```toml
[apps.npm]
admin_public_ok = true
```

vetctl never tries to log in to NPM, so it cannot tell whether the default
credentials were changed. Change them right after setup.
