# AuthPF-API

A RESTful HTTP API for pf user rules.

## Overview

**AuthPF-API** is a Go-based REST API that provides a secure interface for managing pf user rules on FreeBSD and OpenBSD systems. It allows users to activate and deactivate pf rules through HTTP endpoints with JWT token authentication and fine-grained permission control.
The original authpf is "_a user shell for authenticating gateways_" ([OpenBSD manual](https://man.openbsd.org/authpf)) and is based on SSH logins.
AuthPF-API provides an HTTP(S)-based alternative for loading and unloading pf user rules.

## Features

- 🔐 **JWT Authentication** - Secure token-based authentication
- 👥 **Role-Based Access Control (RBAC)** - Fine-grained permission management
- ⏱️ **Automatic Expiration** - Rules automatically expire after configured timeout
- 🔄 **Scheduled Cleanup** - Periodic cleanup of expired rules
- 🏗️ **Cross-Platform Build** - Support for FreeBSD and OpenBSD on multiple architectures
- 🧑‍💼 **Non-root operation** - Run as a non-root user, with privilege escalation via sudo or doas for `pfctl` commands
- 🎚️ **PF Macros** - Support for user-defined pf macros
- 📋 **PF Table Support** - Automatically track active user IPs in a pf table (global or per-user)

## Supported Platforms

### Operating Systems
- FreeBSD
- OpenBSD
- macOS
- Other pf-based operating systems with anchor support

### Architectures
- amd64 (x86-64)
- arm64 (ARM 64-bit)

## Requirements

- Go 1.27.4 or higher
- pfctl binary (usually pre-installed on BSD systems)
- Optional: sudo or doas for privilege escalation

## Installation

### From Source

```sh
# Clone the repository
git clone https://github.com/scd-systems/authpf-api.git
cd authpf-api

# Build for current system
make build

# Or build for all platforms
make build-all

# Run the application
./build/authpf-api-freebsd-amd64 -foreground
```

### Using Make

```sh
# Show available targets
make help

# Build for specific platform
make build GOOS=freebsd GOARCH=amd64

# Run tests
make test

# Generate coverage report
make coverage-html
```

## Configuration

The application is configured via a YAML configuration file. By default, it uses `/usr/local/etc/authpf-api.conf`.

All supported configuration parameters are validated at startup. The server exits on the first
invalid value, so a misconfiguration is reported before pf is touched. Unknown YAML keys are
currently ignored. An optional parameter that is empty or missing is skipped (required parameters
are reported as missing instead). Before the file is parsed, its permissions are checked: a
configuration that is group- or world-readable is refused with
`config file has insecure permissions: 0644 (should be 0640)`. The tables below list the accepted
values and the validity conditions checked at startup.

Two of these rules are deliberately strict:

- `authpf.flushFilter` does not accept `Sources` or `Reset`. Both modifiers act on global pf state
  instead of the `authpf.anchorName` anchor that authpf-api always passes with `-a`.
- `authpf.anchorName` allows the characters `[A-Za-z0-9_.]` only — no `-`, same as `authpf.pfTable`.
  `anchorName: authpf-api` does not start; use e.g. `anchorName: authpf`.

### Configuration Parameters

#### Defaults Section

| Parameter | Description | Required |
|-----------|-------------|----------|
| `defaults.pfctlBinary` | Path to the pfctl binary executable (e.g., /sbin/pfctl). An absolute path, or a program name that is found in `PATH`. It must be a regular file with an execute bit and be accessible by the user running the API; otherwise authpf-api aborts startup. | Yes |

#### AuthPF Section

| Parameter | Description | Required |
|-----------|-------------|----------|
| `authpf.timeout` | Set the maximum timeout for authpf anchors (e.g., 30m, 1h). Defines how long the pf rules will be active until the scheduler removes it again. Go duration format (`s`, `m`, `h` — there is no `d` unit), at least 1s and at most 24h. An unusable value aborts startup. | Yes |
| `authpf.userRulesRootFolder` | Root directory where user-specific rule files are stored (e.g., /etc/authpf/users). Each user gets a subdirectory here. Must be an absolute path to an existing, readable directory; authpf-api aborts startup otherwise. The directory is never created by the server. | Yes |
| `authpf.userRulesFile` | Filename for user rules within the userRulesRootFolder (e.g., authpf.rules). This file is loaded when a user activates their anchors. A plain file name only: no `/` or `\`, no `..`, no leading dot, characters `[A-Za-z0-9_.]`. Validated at startup. | Yes |
| `authpf.anchorName` | Name of the PF anchor to use for rule management (e.g., authpf). Only the characters `[A-Za-z0-9_.]` — no `-`, no `/`, no spaces and no shell metacharacters, because the name is passed to `pfctl` as part of the anchor path. Validated at startup; must match the anchor name configured in `/etc/pf.conf`. | Yes |
| `authpf.flushFilter` | List of flush targets for pfctl command. Each entry is flushed separately as `pfctl -a <anchorName>/<user>(<userId>) -F <target>`. Allowed values: `nat`, `queue`, `ethernet`, `rules`, `states`, `info`, `Tables`, `osfp`, `all` (exact spelling, no abbreviations). `Sources` and `Reset` are rejected: they act on global pf state, not on the anchor. Whitespace, path separators and a leading `-` are rejected too. | Yes |
| `authpf.onStartup` | Specifies the startup anchor loading. Possible Values are (import, importflush). Import just loads existing anchors. Value `importflush` clears the anchors after importing them from pf. Default `none`. Any other value aborts startup. | No |
| `authpf.onShutdown` | Remove all activated user rules when the api server shuts down. Allowed values: `none` (default), `flushall`. Any other value aborts startup. | No |
| `authpf.schedulerInterval` | Interval of the scheduler loop that expires anchors. Either a bare number of seconds (e.g. `60`) or a Go duration (`90s`, `2m`, `720h`; there is no `d` unit). Minimum 1s, maximum 30 days. Default is 60 seconds when the parameter is empty. | No |
| `authpf.pfTable` | Name of a global pf table to track active user IPs (characters `[A-Za-z0-9_.]`). When set, the user's IP is added to this table on anchor activation and removed on deactivation. The table must exist in `pf.conf` before starting authpf-api — a missing table aborts startup. Leave empty to disable. | No |

#### Server Section

| Parameter | Description | Required |
|-----------|-------------|----------|
| `server.bind` | IP address to bind the server to (e.g., 127.0.0.1 for localhost only). Use 0.0.0.0 to listen on all interfaces. Accepted: an IPv4 or IPv6 address literal (`0.0.0.0`, `::`, or the bracketed form `[::1]`) or the name `localhost`. Write IPv6 addresses with brackets — the port is appended as `<bind>:<port>`. Hostnames, `host:port` and CIDR notations are rejected at startup. | Yes |
| `server.port` | Port number for the HTTP/HTTPS server (e.g., 8080). Ensure the port is not already in use and firewall allows access. | Yes |
| `server.ssl.certificate` | Path to SSL certificate file (leave empty to disable SSL). Required for HTTPS connections. Absolute paths and paths relative to the working directory are both accepted. | No |
| `server.ssl.key` | Path to SSL private key file (e.g., key.pem). Must match the certificate and be readable by the server process. Setting a key without a certificate (or a certificate without a key) is a configuration error and aborts startup. | No |
| `server.ssl.tlsVersion` | Lowest TLS version the HTTPS listener accepts. Allowed values: `1.2`, `1.3`. Empty (default) means `1.3`. Quote-free `1.3` and quoted `"1.3"` are both accepted. Lower it to `1.2` only for clients that cannot do TLS 1.3 (LibreSSL builds such as macOS `/usr/bin/curl`); `1.0` and `1.1` are deprecated by RFC 8996 and rejected, and so is anything above `1.3`, because crypto/tls would then refuse every handshake while the server keeps listening. Configuring it without a certificate is an error. | No |
| `server.jwtSecret` | JWT secret key for token signing. In production, configure a strong, random value of at least 32 characters. A shorter or whitespace-only configured value aborts startup. If unset, a random secret is generated at startup. | No |
| `server.jwtTokenTimeout` | JWT token timeout. A bare number is hours (`8`, the default when unset); the units `m`, `h` and `d` are also accepted (`30m`, `8h`, `2d`), up to 30 days. Unlike `authpf.timeout`, the `d` unit is allowed here. An unusable value aborts startup. | No |
| `server.elevatorMode` | Elevator mode for privilege escalation. Allowed values are exactly `none`, `sudo` or `doas` (case sensitive); `sudo` and `doas` must be found in `PATH`. Required when running server as non-root user (recommended). An unknown value aborts startup. | Yes |
| `server.logfile` | Path to the server logfile (e.g., /var/log/authpf-api.log). Relative paths are allowed. The file is opened (created, mode 0640) on every startup — also with `-foreground`, which logs to stdout — so a wrong path or an unwritable directory aborts startup. | Yes |

#### RBAC Section

##### Roles

| Parameter | Description |
|-----------|-------------|
| `rbac.roles.<name>.permissions` | List of permission strings assigned to this role (e.g., `activate_own_rules`, `view_other_rules`). Only the six values listed in [RBAC - Permissions](#rbac---permissions) are accepted, an unknown value aborts startup. An empty list is allowed, duplicated entries are ignored. |

##### Users

| Parameter | Description | Required |
|-----------|-------------|----------|
| `rbac.users.<name>.password` | Bcrypt password hash for this user. Generate with `./authpf-api -gen-user-password`. Empty values, plain-text passwords and malformed or unsupported bcrypt hashes abort startup; the error names the user, never the hash. | Yes |
| `rbac.users.<name>.role` | Role assigned to this user. Must be a non-empty key defined under `rbac.roles`; an unknown role aborts startup. | Yes |
| `rbac.users.<name>.userId` | Numeric user ID used as the pf anchor suffix (e.g., `authpf/username(1001)`). Defaults to `0` if not set. Must not be negative; positive values must be unique across users. | No |
| `rbac.users.<name>.userIp` | Pin a static IP address passed as the `user_ip` macro to `pfctl`. If omitted, the remote client IP of the HTTP request is used. Also the address used for anchors adopted by `onStartup: import`. | No |
| `rbac.users.<name>.macros` | Map of arbitrary key/value pairs passed as additional `-D key=value` arguments to `pfctl`. Must also be declared in the user's pf rules file. | No |
| `rbac.users.<name>.pfTable` | Override the global `authpf.pfTable` for this specific user. If set, this user's IP is tracked in this table instead of the global one. The table must exist in `pf.conf`. | No |

In addition, `rbac.users` must contain at least one user and user names must match `[a-zA-Z0-9_-]+`
with at most 255 characters — the same contract the API applies to requests.

### Environment Variables

```sh
# Configuration file path
export CONFIG_FILE=/path/to/config.yaml

# Log level (debug, info, warn, error)
export LOG_LEVEL=info
```

### Command-Line Flags

```sh
# Show version and exit
./authpf-api -version

# Log to stdout instead of logfile
./authpf-api -foreground

# Generate a bcrypt password hash
./authpf-api -gen-user-password

# List registered extensions
./authpf-api -list-extensions

# Override config file path
./authpf-api -c /path/to/config.yaml

# Override log level
./authpf-api -v debug
```

## API Endpoints

### Authentication

#### Login
```http
POST /login
Content-Type: application/json

{
  "username": "authpf-user1",
  "password": "SHA256"
}
```

**Response (200 OK):**
```json
{
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
}
```

### AuthPF Rules

All endpoints require JWT authentication via `Authorization: Bearer <token>` header.

#### Activate Rule
```http
POST /api/v1/authpf/activate?timeout=30m
Authorization: Bearer <token>
Content-Type: application/json
```

**Response (201 Created):**
```json
{
  "status": "activated",
  "user": "authpf-user1",
  "msg": "authpf anchor is being loaded"
}
```

#### Deactivate Rule
```http
DELETE /api/v1/authpf/activate
Authorization: Bearer <token>
Content-Type: application/json

{}
```

**Response (202 Accepted):**
```json
{
  "status": "queued",
  "user": "authpf-user1",
  "msg": "authpf anchor is being unloaded"
}
```

#### Get the status of all activated rules
```http
GET /api/v1/authpf/all
Authorization: Bearer <token>
```

**Response (200 OK):**
```json
{
  "authpf-user1": {
    "username": "authpf-user1",
    "timeout": "30m",
    "client_ip": "192.168.1.100",
    "expireat": "2026-01-07T22:00:00Z"
  }
}
```

#### Delete All Rules (Admin Only)
```http
DELETE /api/v1/authpf/all
Authorization: Bearer <token>
```

**Response (200 OK):**
```json
{
  "status": "cleared"
}
```

### Query Parameters:

| Parameter | Description |
|-----------|-------------|
| `authpf_username` | Activate/Deactivate the authpf rules from another user (requires activate_other_rules/deactivate_other_rules permissions in role) |
| `timeout` | Modify the authpf expire timeout (default 30m) |

Example:

```http
POST /api/v1/authpf/activate?authpf_username=othername
Authorization: Bearer <token>
```

## RBAC - Permissions

### Available Permissions

| Permission | Description |
|-----------|-------------|
| `activate_own_rules` | Allow user to activate authpf rules |
| `activate_other_rules` | Allow user to activate rules from other users |
| `deactivate_own_rules` | Allow user to deactivate their own rules |
| `deactivate_other_rules` | Allow user to deactivate rules from other users |
| `view_own_rules` | Allow user to view their own rules status |
| `view_other_rules` | Allow user to view rules status from other users |

## User IP and Macro Settings

### User IP (`userIp`)

By default, authpf-api uses the **remote client IP address** of the HTTP request as the `user_ip` macro value passed to `pfctl` when loading a user's anchor rules. This allows pf rules to dynamically reference the connecting client's IP.

For scenarios where the client IP is dynamic, behind a NAT, or should be overridden for security reasons, you can **pin a static IP** per user via the `userIp` field in the RBAC user configuration:

```yaml
rbac:
  users:
    authpf-user1:
      role: user
      userId: 1001
      userIp: 192.168.0.10   # fixed IP — client IP from the request is ignored
```

When `userIp` is set, the configured value is always passed as `-D user_ip=<value>` to `pfctl`, regardless of the actual source IP of the HTTP request. If `userIp` is omitted, the real client IP is used automatically.

> **Note:** During anchor import on startup (`onStartup: import` / `importflush`) the `user_ip` cannot be recovered from pf and it takes its address from `rbac.users.<name>.userIp`. If that is not set, `user_ip` is defined as `unknown`.
>
> An anchor with address `unknown` is still unloaded on deactivate, expiry and shutdown, but the address that was added to `authpf.pfTable` when it was loaded cannot be revoked automatically. The API logs a warning naming the command (`pfctl -t <table> -T delete <ip>`). Set `userIp` for users whose activation may survive a restart to keep that revocation automatic.

---

### Macro Settings (`macros`)

In addition to the built-in `user_ip` and `user_id` macros, authpf-api supports **arbitrary user-defined macros** per user. These are passed as additional `-D key=value` arguments to `pfctl` when the user's anchor is loaded, making them available inside the user's pf rules file.

```yaml
rbac:
  users:
    authpf-user1:
      role: user
      userId: 1001
      macros:
        server_1_port: 22
        server_1_addr: 10.127.2.1
```

The above configuration results in the following `pfctl` invocation (simplified):

```sh
pfctl -a authpf/authpf-user1(1001) \
  -D user_ip=<client_ip> \
  -D user_id=1001 \
  -D server_1_port=22 \
  -D server_1_addr=10.127.2.1 \
  -f /etc/authpf/users/authpf-user1/authpf.rules
```

The macros must also be declared and used inside the corresponding `authpf.rules` file of the user:

```
server_1_port = $server_1_port
server_1_addr = $server_1_addr

pass in proto tcp from $user_ip to $server_1_addr port $server_1_port
```

> **Important:** When using `elevatorMode: sudo`, the sudoers `Cmnd_Alias` must be updated to allow the additional `-D` arguments. Use a broad regex pattern to cover all macro key/value pairs:
> ```
> /sbin/pfctl ^-a authpf/([a-zA-Z0-9_-]+)(\([0-9]+\))? -D [a-zA-Z0-9_-]+=[a-zA-Z0-9_.+-]+ -f /etc/authpf/users/[a-zA-Z0-9_-]+/authpf.rules$
> ```

---

## PF Table Support

authpf-api can automatically track active user IPs in a pf table — similar to the original [authpf(8)](https://man.freebsd.org/cgi/man.cgi?query=authpf) behaviour. This allows pf rules to reference the set of currently authenticated users by table name.

### How it works

- When a user's anchor is **activated**, their `user_ip` is added to the configured pf table via `pfctl -t <table> -T add <ip>`.
- When a user's anchor is **deactivated**, their IP is removed via `pfctl -t <table> -T delete <ip>`.
- On **startup**, authpf-api verifies that all configured tables exist.
- A **global table** applies to all users. A **per-user table** overrides the global one for that specific user.

### Priority

```
user.pfTable (if set)  →  authpf.pfTable (global, if set)  →  no table management
```

### Configuration

**Global table** (applies to all users without a per-user override):

```yaml
authpf:
  pfTable: authpf_users
```

**Per-user table** (overrides the global table for this user):

```yaml
rbac:
  users:
    authpf-user1:
      role: user
      userId: 1001
      pfTable: custom_table_user1   # overrides authpf.pfTable
```

### Required pf.conf entry

The table must be declared as `persist` in `/etc/pf.conf` before starting authpf-api:

```
table <authpf_users> persist
```

Without `persist`, pf will remove the table when it becomes empty, causing subsequent `pfctl -T add` calls to fail.

### Error behaviour

| Operation | On failure |
|---|---|
| Add IP on activate | **Fatal** — HTTP 500 returned, the anchor loaded in step 1 is unloaded again |
| Remove IP on deactivate | **Warn only** — logged, anchor is still flushed |
| Remove IP on shutdown / deactivate-all | **Warn only** — logged, all anchors are still flushed |
| Table existence check on startup | **Fatal** — server refuses to start |

### Elevator (sudo) — additional rules

When using `elevatorMode: sudo`, the sudoers `Cmnd_Alias` must include the table management commands:

```
/sbin/pfctl ^-t [a-zA-Z0-9_]+ -T add [0-9a-zA-Z:.]+$, \
/sbin/pfctl ^-t [a-zA-Z0-9_]+ -T delete [0-9a-zA-Z:.]+$, \
/sbin/pfctl ^-t [a-zA-Z0-9_]+ -T show$
```

See the full updated sudo example in the [Elevator Setup](#elevator-setup) section below.

---

## Setup PF

Before using authpf-api, verify that the authpf anchors are configured in `pf.conf`.

`/etc/pf.conf`
```
nat-anchor "authpf/*"
rdr-anchor "authpf/*"
binat-anchor "authpf/*"
anchor "authpf/*"
```

Also verify that the anchor name matches the one in the configuration file (`authpf.anchorName: authpf`).

## Setup SSL for AuthPF-API

### Create a Self-Signed Root CA and SSL Certificate

Create the root CA key

```sh
openssl ecparam -genkey -name secp384r1 | openssl ec -aes256 -out rootCA.key
```

Self-sign the root CA

```sh
openssl req -x509 -new -nodes -key rootCA.key -sha256 -days 3650 -out rootCA.crt
```

Create a server certificate and sign it with the root CA certificate

```sh
openssl ecparam -genkey -name prime256v1 -noout -out mydomain.com.key
openssl req -new -key mydomain.com.key -out mydomain.com.csr

cat > ./mydomain.com.ext << _EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = mydomain.com
DNS.2 = www.mydomain.com
_EOF

openssl x509 -req -in mydomain.com.csr -CA rootCA.crt -CAkey rootCA.key -CAcreateserial -out mydomain.com.crt -days 397 -sha256 -extfile mydomain.com.ext
```
### Configure authpf-api.conf

```yaml
server:
  ssl: 
    certificate: mydomain.com.crt
    key: mydomain.com.key
    tlsVersion: 1.3
```

Restart authpf-api.

Copy `rootCA.crt` to clients so they can verify the server certificate.

## Elevator Setup

When running authpf-api as non-root user, an elevator setup is required.
AuthPF-API currently supports sudo and doas.

### Configure Sudo

Sudoers File:
```
  Cmnd_Alias AUTHPF_API_COMMANDS = /sbin/pfctl -sA, \
      /sbin/pfctl ^-a authpf/([a-zA-Z0-9_-]+)(\([0-9]+\))? -D user_ip=[0-9.]+ -D user_id=[0-9]+ -f /etc/authpf/users/[a-zA-Z0-9_-]+/authpf.rules$, \
      /sbin/pfctl ^-a authpf/([a-zA-Z0-9_-]+)(\([0-9]+\))? -F nat$, \
      /sbin/pfctl ^-a authpf/([a-zA-Z0-9_-]+)(\([0-9]+\))? -F rules$, \
      /sbin/pfctl ^-a authpf/([a-zA-Z0-9_-]+)(\([0-9]+\))? -F queue$, \
      /sbin/pfctl ^-a authpf/([a-zA-Z0-9_-]+)(\([0-9]+\))? -F states$, \
      /sbin/pfctl ^-a authpf/([a-zA-Z0-9_-]+)(\([0-9]+\))? -F Tables$, \
      /sbin/pfctl ^-a authpf/([a-zA-Z0-9_-]+)(\([0-9]+\))? -F all$, \
      /sbin/pfctl ^-t [a-zA-Z0-9_]+ -T add [0-9a-fA-F:.]+$, \
      /sbin/pfctl ^-t [a-zA-Z0-9_]+ -T delete [0-9a-fA-F:.]+$, \
      /sbin/pfctl ^-t [a-zA-Z0-9_]+ -T show$
  %_authpf-api ALL=(root)  NOPASSWD: AUTHPF_API_COMMANDS
```

> **Note:** The three pf table rules are only required when `authpf.pfTable` or any `rbac.users.<name>.pfTable` is configured. They cover IPv4 and IPv6 addresses for add/delete, and the startup existence check for show.

Configure authpf-api.conf

```yaml
server:
  elevatorMode: sudo
```

### Configure Doas

doas.conf:
```
permit nopass :authpf as root cmd /sbin/pfctl
```

Configure authpf-api.conf

```yaml
server:
  elevatorMode: doas
```

#### Doas Security Considerations

- The doas setup is similar to sudo, but with some restrictions. Doas does not yet support regular expressions for command arguments. One workaround is to use the `pfctl_wrapper` script in `scripts/`.
- **Why not use flush all (`pfctl -a "authpf/user" -Fa`) and flush each filter separately?** On FreeBSD 15.0-RELEASE, flushing all results in the error `pfctl: Operation not supported by device` and exit code 1. This is related to a [NETLINK change](https://bugs.freebsd.org/bugzilla/show_bug.cgi?id=291981).

## Import Existing Anchors

AuthPF-API can import existing authpf anchors.
Three modes are configurable:
- none
- import
- importflush

If no import is required, set this parameter to `none` or leave it empty.
The `import` mode parses the output of `pfctl -sA` and imports all existing anchors (`authpf/NAME(USERID)`).
The `importflush` mode does the same, then immediately removes and flushes the imported anchors.

### Configure import

```yaml
authpf:
  onStartup: import # valid modes: none, import, importflush
```

### Limitations

1. The `user_ip` macro value cannot be recovered from pf. An imported anchor uses the address from `rbac.users.<name>.userIp`; if that is not configured, `user_ip` is set to `unknown`. The anchor is still unloaded on deactivation, expiry, and shutdown, but any corresponding `pfTable` entry can only be removed manually (`pfctl -t <table> -T delete <ip>`). The API logs a warning when this is necessary.
2. The expiration time is calculated from `authpf.timeout` and the current server time.

## Extension System

AuthPF-API supports a modular extension system that allows you to add custom HTTP routes, inject global middleware, and access server configuration — all without modifying the core codebase.

### Architecture

The core `Extension` interface is **framework-agnostic**, using only `net/http` types.

```
Extension (core)
├── Name() string
├── Version() string
└── Init(Context, map[string]any) error
└── InterfaceVersion() int

RouteProvider (optional)
└── Routes() []Route  — stdlib http.HandlerFunc

MiddlewareProvider (optional)
└── Middleware() []func(http.Handler) http.Handler
```

### ReadOnlyAnchorsDB

Extensions receive a **read-only** view of the in-memory AnchorsDB via `Context.DB`. This interface (`authpf.ReadOnlyAnchorsDB`) exposes:

| Method | Description |
|--------|-------------|
| `Get(username)` | Return the anchor for a user, or `nil` |
| `Len()` | Number of active anchors |
| `IsActivated(username)` | Check if a user has an active anchor |
| `Range(fn)` | Iterate over all active anchors |

### Enabling Extensions

Extensions can be enabled in the config file under the `extensions` key:

```yaml
extensions:
  - name: prometheus-metrics
  - name: rate-limit
    config:
      rate: 10        # requests per second
      burst: 30       # burst allowance
      expiresIn: 10m  # stale entry cleanup interval
  - name: file-rbac
    config:
      file: /usr/local/etc/authpf-api/rbac.yaml
      watch: true     # enable fsnotify hot-reload
```

> **Startup validation:** every entry in `extensions` must have a `name`, that name must match
> `^[A-Za-z0-9][A-Za-z0-9._-]*$`, and no name may be listed twice. A duplicate would be instantiated
> and `Init()`'d twice — two fsnotify watchers on one file for `file-rbac`, two middleware instances
> for `rate-limit` — so the server refuses to start. Unknown names are reported by the loader
> (`extension "x" not found`). The contents of `config:` are **not** validated here: each extension
> validates its own keys in
> [`authpf-api-extensions`](https://github.com/scd-systems/authpf-api-extensions).
>
> This also applies to the RBAC file `file-rbac` reads: it is checked by the extension, not by the
> `rbac.*` startup validation of `authpf-api.conf`, so the external file is validated less strictly
> than the same settings written inline (no bcrypt format check, no `userId` duplicate check).

### Creating an Extension

An extension is a Go package that implements the `extension.Extension` interface and registers itself via `init()`:

```go
package myextension

import (
	"net/http"

	"github.com/scd-systems/authpf-api/pkg/extension"
)

func init() {
	extension.Register("my-extension", func() extension.Extension {
		return &myExtension{}
	})
}

type myExtension struct {
	// fields initialized in Init()
}

// Extension Name and Version
func (e *myExtension) Name() string  { return "my-extension" }
func (e *myExtension) Version() string { return "1.0.0" }

// Extension Interface Version
func (e *myExtension) InterfaceVersion() int { return 1 }

func (e *myExtension) Init(ctx extension.Context, cfg map[string]any) error {
	// ctx.Config  — server config (writable)
	// ctx.DB      — read-only AnchorsDB
	// ctx.Logger  — zerolog logger
	// ctx.Done()  — shutdown signal (stdlib context.Context)
	return nil
}

func (e *myExtension) Routes() []extension.Route {
	return []extension.Route{
		{Method: "GET", Path: "/my-route", Handler: e.handleMyRoute},
	}
}

func (e *myExtension) handleMyRoute(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("hello"))
}
```

### Building with Extensions

To include an extension, add a blank import in `cmd/main.go`:

```go
import _ "github.com/repo/my-extension"
```

The `init()` function registers the extension, and it is loaded at startup when its name appears in the config.

### Example Extensions

Three example extensions are available in the [authpf-api-extensions repository](https://github.com/scd-systems/authpf-api-extensions):

| Extension | Path | Description |
|-----------|------|-------------|
| **Prometheus Metrics** | `github.com/scd-systems/authpf-api-extensions/v1/prometheus-metrics` | Exposes `/metrics` with active anchor and user counts |
| **Rate Limiting** | `github.com/scd-systems/authpf-api-extensions/v1/rate-limit` | Global per-IP rate limiter with configurable rate/burst |
| **File RBAC** | `github.com/scd-systems/authpf-api-extensions/v1/file-rbac` | External RBAC YAML file with optional fsnotify hot-reload |

---

## Development

### Running Tests

```sh
# Run all tests
make test

# Run tests with verbose output
make test-verbose

# Generate coverage report
make coverage

# Generate HTML coverage report
make coverage-html
```

### Code Quality

```sh
# Format code
make fmt

# Run linter
make lint

# Run go vet
make vet
```

### Building

```sh
# Build for current system
make build

# Build for FreeBSD
make build-freebsd

# Build for OpenBSD
make build-openbsd

# Build for all platforms
make build-all
```

## Logging

The application uses structured logging with zerolog. Logs can be output to:

1. **Logfile** (default) - Configured in `server.logfile`
2. **Stdout** - Use `-foreground` flag

## User Password Generation

AuthPF-API combines **SHA-256** and **bcrypt** for password hashing. Use the `-gen-user-password` flag to generate a bcrypt hash for a new user's password. First, the password entered with `-gen-user-password` is hashed with SHA-256; the resulting hash is then hashed with bcrypt. The API expects the user's password as a SHA-256 hash during authentication.

### Interactive Mode

Generate a password hash interactively (password input is hidden):

```sh
./authpf-api -gen-user-password
Enter password:
$2a$10$N9qo8uLOic.......
```

### Piped Mode

Generate a password hash by piping the password:

```sh
echo -n "your-password" | ./authpf-api -gen-user-password
$2a$10$N9qo8uLOickgx2ZM........
```

### Adding Users to Configuration

Copy the generated hash and add it to your configuration file (`/usr/local/etc/authpf-api.conf`):

```yaml
rbac:
  users:
    authpf-userX:
      password: $2a$10$abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGHIJKLMNOPQR
      role: user
    authpf-admin:
      password: $2a$10$abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGHIJKLMNOPQR
      role: admin
```

### User Management with authpf-api-cli

For comprehensive user and rule management, use the **authpf-api-cli** tool. Refer to the [authpf-api-cli documentation](https://github.com/scd-systems/authpf-api-cli) for detailed instructions on managing users, roles, and permissions.

## Troubleshooting

### Connection Refused
- Verify server is running: `ps aux | grep authpf-api`
- Check bind address and port in configuration
- Ensure firewall allows connections

### Authentication Failed
- Verify username and password are correct
- Check user exists in configuration
- Verify password hash is correct

### Rule Not Loading
- Check pfctl binary path in configuration
- Verify user has permission to run pfctl
- Check authpf rules file exists and is readable
- Review logs for detailed error messages

### Permission Denied
- Verify user role has required permission
- Check RBAC configuration
- Review logs for permission errors

## Contributing

Contributions are welcome!

Please ensure:

1. Code follows Go conventions
2. All tests pass: `make test`
3. Code is formatted: `make fmt`
4. Linter passes: `make lint`
5. Commit messages are descriptive

## License

See LICENSE file for details.

## Support

For issues, questions, or suggestions, please open an issue in the repository.
