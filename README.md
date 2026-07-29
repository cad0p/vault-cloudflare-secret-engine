# vault-cloudflare-secret-engine

[![CI](https://github.com/kalw/vault-cloudflare-secret-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/kalw/vault-cloudflare-secret-engine/actions/workflows/ci.yml)
[![Release](https://github.com/kalw/vault-cloudflare-secret-engine/actions/workflows/release.yml/badge.svg)](https://github.com/kalw/vault-cloudflare-secret-engine/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/kalw/vault-cloudflare-secret-engine?sort=semver&logo=github)](https://github.com/kalw/vault-cloudflare-secret-engine/releases/latest)
[![Go version](https://img.shields.io/github/go-mod/go-version/kalw/vault-cloudflare-secret-engine?logo=go)](go.mod)
[![Go Report Card](https://goreportcard.com/badge/github.com/kalw/vault-cloudflare-secret-engine)](https://goreportcard.com/report/github.com/kalw/vault-cloudflare-secret-engine)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-blue)](LICENCE.md)

**Platforms** — cross-compiled in CI:

| OS | amd64 | arm64 |
|---|---|---|
| ![linux](https://img.shields.io/badge/linux-FCC624?logo=linux&logoColor=black) | [![](https://img.shields.io/github/actions/workflow/status/kalw/vault-cloudflare-secret-engine/ci.yml?job=Build+linux%2Famd64&label=amd64)](https://github.com/kalw/vault-cloudflare-secret-engine/actions/workflows/ci.yml) | [![](https://img.shields.io/github/actions/workflow/status/kalw/vault-cloudflare-secret-engine/ci.yml?job=Build+linux%2Farm64&label=arm64)](https://github.com/kalw/vault-cloudflare-secret-engine/actions/workflows/ci.yml) |
| ![macOS](https://img.shields.io/badge/macOS-000000?logo=apple&logoColor=white) | [![](https://img.shields.io/github/actions/workflow/status/kalw/vault-cloudflare-secret-engine/ci.yml?job=Build+darwin%2Famd64&label=amd64)](https://github.com/kalw/vault-cloudflare-secret-engine/actions/workflows/ci.yml) | [![](https://img.shields.io/github/actions/workflow/status/kalw/vault-cloudflare-secret-engine/ci.yml?job=Build+darwin%2Farm64&label=arm64)](https://github.com/kalw/vault-cloudflare-secret-engine/actions/workflows/ci.yml) |
| ![FreeBSD](https://img.shields.io/badge/FreeBSD-AB2B28?logo=freebsd&logoColor=white) | [![](https://img.shields.io/github/actions/workflow/status/kalw/vault-cloudflare-secret-engine/ci.yml?job=Build+freebsd%2Famd64&label=amd64)](https://github.com/kalw/vault-cloudflare-secret-engine/actions/workflows/ci.yml) | [![](https://img.shields.io/github/actions/workflow/status/kalw/vault-cloudflare-secret-engine/ci.yml?job=Build+freebsd%2Farm64&label=arm64)](https://github.com/kalw/vault-cloudflare-secret-engine/actions/workflows/ci.yml) |
| ![OpenBSD](https://img.shields.io/badge/OpenBSD-F2CA30?logo=openbsd&logoColor=black) | [![](https://img.shields.io/github/actions/workflow/status/kalw/vault-cloudflare-secret-engine/ci.yml?job=Build+openbsd%2Famd64&label=amd64)](https://github.com/kalw/vault-cloudflare-secret-engine/actions/workflows/ci.yml) | [![](https://img.shields.io/github/actions/workflow/status/kalw/vault-cloudflare-secret-engine/ci.yml?job=Build+openbsd%2Farm64&label=arm64)](https://github.com/kalw/vault-cloudflare-secret-engine/actions/workflows/ci.yml) |

A Vault secrets engine that issues short-lived Cloudflare API tokens on demand:

- Tokens are minted via the Cloudflare API and automatically revoked when the Vault lease expires
- Supports both account-scoped and user-scoped token contexts
- Full Cloudflare token policy model — permission groups, resource scopes, IP restrictions
- Access gated by standard Vault ACLs

## Install (pre-built binary)

1. Download the asset matching your Vault server from the
   [latest release](https://github.com/kalw/vault-cloudflare-secret-engine/releases/latest),
   e.g. `vault-cloudflare-secret-engine_<version>_linux_amd64`, together with
   `checksums.txt`.

2. Verify and install it into Vault's `plugin_directory` under the plugin's
   command name:

   ```bash
   sha256sum --ignore-missing -c checksums.txt
   install -m 0755 vault-cloudflare-secret-engine_<version>_linux_amd64 \
     /etc/vault/plugins/vault-cloudflare-secret-engine
   ```

3. Register the plugin and enable the secrets engine:

   ```bash
   SHASUM=$(sha256sum /etc/vault/plugins/vault-cloudflare-secret-engine | cut -d ' ' -f1)
   vault write sys/plugins/catalog/vault-cloudflare-secret-engine \
     sha_256="$SHASUM" command="vault-cloudflare-secret-engine"
   vault secrets enable -path="cloudflare" -plugin-name="vault-cloudflare-secret-engine" plugin
   ```

Check a binary's build metadata at any time with
`vault-cloudflare-secret-engine --version`.

### Setup

1. Configure the backend with the parent credentials used to mint and revoke tokens.

    The config holds a credential per **token context** — provide account
    credentials, user credentials, or both. A role's `token_type` then selects
    which one is used, and generation fails if the matching context is not
    configured.

    ```text
    $ vault write cloudflare/config \
        cloudflare_account_id="<account-id>" \
        cloudflare_api_token="<account-parent-token>" \
        cloudflare_user_api_token="<user-parent-token>"
    Success! Data written to: cloudflare/config
    ```

    Configure both contexts as above, or just the one you need — set only
    `cloudflare_account_id` + `cloudflare_api_token` for account tokens, or only
    `cloudflare_user_api_token` for user tokens.

    | Field | Context | Cloudflare permission the parent token needs |
    | --- | --- | --- |
    | `cloudflare_account_id` + `cloudflare_api_token` | account | Account · API Tokens · Edit |
    | `cloudflare_user_api_token` | user | User · API Tokens · Edit |

    At least one context must be configured (`cloudflare_account_id` and
    `cloudflare_api_token` must be set together). Tokens are stored seal-wrapped
    and never returned in plaintext. Optional `ttl` and `max_ttl` fields control
    the lease duration of generated tokens (defaults: `1h` / `24h`).

### Roles

Tokens are generated from **roles**. A role defines two things:

- **`token_type`** — the Cloudflare token context: `account` (default; service-tied,
  survives an employee leaving) or `user` (tied to the individual that owns the
  parent API token). Some permission groups and operations are only available in
  one context or the other. The matching credential must be configured (see
  Setup) — a `token_type=user` role fails unless `cloudflare_user_api_token` is
  set, and likewise for the account context.
- **`policies`** — a JSON array that maps 1:1 to Cloudflare's token policy model.
  Each policy has an `effect` (`allow`/`deny`, default `allow`), a list of
  `permission_groups`, and a `resources` map. This is where the token's ACL and
  scope live.

Permission groups may be referenced by `id` **or** by `name` — names are
resolved against Cloudflare's live permission-group list when a token is
generated.

> 🔧 **[Policy builder](https://kalw.github.io/vault-cloudflare-secret-engine/)** —
> a hosted page that generates the `policies` JSON and the `vault write` command
> from pick-lists (permission groups, resource scopes). No install required.

```text
$ vault write cloudflare/role/dns-editor \
    token_type="account" \
    ttl="30m" \
    policies='[
      {
        "effect": "allow",
        "permission_groups": [
          {"name": "DNS Write"},
          {"name": "Zone Read"}
        ],
        "resources": {
          "com.cloudflare.api.account.zone.<zone-id>": "*"
        }
      }
    ]'
Success! Data written to: cloudflare/role/dns-editor
```

The `resources` map accepts the full Cloudflare resource model, for example:

| Intent                | `resources` value |
| --------------------- | ----------------- |
| A specific zone       | `{"com.cloudflare.api.account.zone.<zone-id>": "*"}` |
| The whole account     | `{"com.cloudflare.api.account.<account-id>": "*"}` |
| All zones in account  | `{"com.cloudflare.api.account.<account-id>": {"com.cloudflare.api.account.zone.*": "*"}}` |
| A user                | `{"com.cloudflare.api.user.<user-id>": "*"}` |

List and read roles with `vault list cloudflare/role` and
`vault read cloudflare/role/dns-editor`.

#### Restricting tokens by client IP

A role may also pin its tokens to client-IP ranges via Cloudflare's
`condition.request_ip`. Both fields take comma-separated IPv4/IPv6 CIDRs:

```text
$ vault write cloudflare/role/dns-editor \
    token_type="account" \
    policies='[ ... ]' \
    request_ip_in="203.0.113.0/24,2001:db8::/32" \
    request_ip_not_in="203.0.113.7/32"
```

`request_ip_in` is an allow list (the token only works from those addresses);
`request_ip_not_in` is a deny list. Either or both may be set.

### Usage

After a role exists, read its credentials endpoint to mint a token:

```text
$ vault read cloudflare/creds/dns-editor
Key                Value
---                -----
lease_id           cloudflare/creds/dns-editor/9f3c...
lease_duration     30m
lease_renewable    true
role               dns-editor
token              v1.0-d118a65cdfe314202cf969e1fb2e8afc-...
token_id           ed17574386854bf78a67040be0a770b0
token_name         vault-dns-editor-1718450000
```

Each generated token is leased by Vault. When the lease expires or is revoked,
the plugin deletes the token from Cloudflare. A Cloudflare-side expiry equal to
the effective `max_ttl` is also set as a backstop in case Vault never revokes.

Because generation is gated on `cloudflare/creds/<role>`, the standard Vault ACL
system restricts which identities may use which roles.

## R2 temporary S3 credentials

The plugin can also issue **temporary R2 S3 credentials**
(`access_key_id` / `secret_access_key` / `session_token`) via
`cloudflare/r2-creds/<role>`, implementing [Cloudflare's temporary credentials](https://developers.cloudflare.com/r2/api/s3/temporary-credentials/)
with Vault as the broker. A CI runner that needs to push objects to R2 (e.g.
per-PR build artifacts) gets a credential that lives only as long as its Vault
lease — the long-lived R2 parent never appears in the runner's environment.

How it works when you read `cloudflare/r2-creds/<role>`:

1. The plugin mints a **parent** Cloudflare API token scoped to the role's
   single bucket (permission group derived from the role's `scope`), with a
   Cloudflare-side expiry of `ttl + 5m`.
2. It derives the parent's S3 pair locally (`access_key_id = token.id`,
   `secret_access_key = sha256(token.value)`), then **locally HS256-signs the
   temporary-credential JWT** (bucket, `scope` *or* `actions`, paths, `exp`)
   with the parent secret — per Cloudflare's client-side signing spec. Live
   R2 rejects a session JWT carrying both `scope` and `actions`, so when the
   role sets `actions` the JWT carries `actions` and omits `scope`; `scope`
   still selects the parent token's permission group in step 1.
3. Only the **derived triple** is returned and leased for `ttl`. The parent
   token value never leaves Vault.

Security properties:

- **Revocation cascades.** Cloudflare kills all temporary credentials derived
  from a parent the moment it is revoked — so Vault lease expiry (which deletes
  the parent token) also invalidates the S3 triple ahead of its JWT expiry.
  The parent's own `expires_on` is the backstop if Vault never revokes.
- **Not renewable.** The credential's expiry is baked into its signed JWT;
  read again for a fresh one.
- **Temp ≤ parent.** R2 enforces that a temporary credential cannot exceed its
  parent's permissions; the parent is confined to one bucket.

### R2 roles

```text
$ vault write cloudflare/r2-role/vvterm-ota \
    bucket="vvterm-ota" \
    scope="object-read-write" \
    prefixes="pr-{{.pr}}/" \
    ttl="15m"
Success! Data written to: cloudflare/r2-role/vvterm-ota
```

| Field          | Default              | Purpose |
| -------------- | -------------------- | ------- |
| `bucket`       | *(required)*         | R2 bucket the credential is bound to. |
| `account_id`   | config's account ID  | Account owning the bucket. |
| `jurisdiction` | `default`            | Bucket jurisdiction; scopes the parent token's resource (`default`, `eu`, ...). |
| `scope`        | `object-read-write`  | `object-read-only`, `object-read-write`, `admin-read-only`, or `admin-read-write`. |
| `actions`      | —                    | Optional explicit S3 actions (e.g. `PutObject,DeleteObject`); must not exceed `scope`. When set, the session JWT carries `actions` and omits `scope` (live R2 rejects both together); `scope` still picks the parent token's permission group. |
| `prefixes`     | —                    | Key prefixes the credential may access. Go templates, rendered per-read. |
| `objects`      | —                    | Exact object keys, templated like `prefixes`. |
| `ttl`          | `900` (15m)          | Credential lifetime; also the Vault lease. |
| `max_ttl`      | config's `max_ttl`   | Cap for read-time `ttl` overrides. |

The `scope` selects the parent token's permission group:

| `scope`             | Parent permission group              |
| ------------------- | ------------------------------------ |
| `object-read-only`  | Workers R2 Storage Bucket Item Read  |
| `object-read-write` | Workers R2 Storage Bucket Item Write |
| `admin-read-only`   | Workers R2 Storage Read              |
| `admin-read-write`  | Workers R2 Storage Write             |

`prefixes`/`objects` are Go `text/template` strings rendered at read time
against caller-supplied `params` — the operator pins the path shape, the caller
fills in only the variable part. Parameter values must be path-safe
(`[A-Za-z0-9._-]`, no slashes or `..`), so a caller can never escape the
prefix shape the role defines. A missing parameter is an error, not an empty
render.

### Usage (CI)

```text
$ vault read cloudflare/r2-creds/vvterm-ota params=pr=154
Key                 Value
---                 -----
lease_id            cloudflare/r2-creds/vvterm-ota/9f3c...
lease_duration      15m
lease_renewable     false
access_key_id       f267e341f3dd4697bd3b9f71dd96247f
bucket              vvterm-ota
endpoint            https://<account-id>.r2.cloudflarestorage.com
role                vvterm-ota
secret_access_key   9b2e...
session_token       and0LmV5Smti...
```

Feed the triple to any S3 client that supports session tokens:

```sh
export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... AWS_SESSION_TOKEN=...
aws s3 cp artifact.tar.zst \
  --endpoint-url https://<account-id>.r2.cloudflarestorage.com \
  s3://vvterm-ota/pr-154/artifact.tar.zst
```

`ttl` may be overridden per read (`vault read cloudflare/r2-creds/vvterm-ota
ttl=5m params=pr=154`), clamped to the role's `max_ttl`.

## Local Development

### Build the code

```bash
docker build -t vault-plugin .
docker run --rm -d --cap-add=IPC_LOCK -e 'VAULT_DEV_ROOT_TOKEN_ID=myroot' -e 'VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:1234' -p 1234:1234 vault-plugin
```

### Configure the local vault

In a second terminal window...

```bash
export VAULT_ADDR='http://0.0.0.0:1234'
vault login myroot

# The Docker image builds the plugin internally, so the SHA-256 must be taken
# from the binary inside the container (Vault hashes that exact file). Hashing a
# separately built host binary will fail with "checksums did not match".
CID=$(docker ps -q --filter ancestor=vault-plugin | head -1)
SHASUM=$(docker exec "$CID" sha256sum /vault/plugins/vault-cloudflare-secret-engine | cut -d ' ' -f1)

vault write sys/plugins/catalog/vault-cloudflare-secret-engine sha_256="$SHASUM" command="vault-cloudflare-secret-engine"
vault secrets enable -path="cloudflare" -plugin-name="vault-cloudflare-secret-engine" plugin

# Configure either or both contexts. GitHub Actions secrets are write-only, so
# reuse the same values locally (e.g. the $CF_* env vars you set them from).
vault write cloudflare/config \
  cloudflare_account_id="$CF_ACCOUNT" \
  cloudflare_api_token="$CF_TOKEN" \
  cloudflare_user_api_token="$CF_TOKEN_USER"
```

> Tip: `-dev-plugin-dir=/vault/plugins` on the dev server auto-registers plugins
> and skips the manual `sha_256` registration entirely — handy for iterating.

### Tests

Unit tests run with no external dependencies:

```bash
go test ./...
```

There is also an acceptance test that mints and revokes a real token against
the live Cloudflare API. It is skipped unless `VAULT_ACC` is set:

The test has two subtests, one per token context:

```bash
export VAULT_ACC=1
export CLOUDFLARE_ACCOUNT_ID="<account-id>"

# account-context case (token_type=account)
export CLOUDFLARE_API_TOKEN="<parent-account-token>"   # needs "Account · API Tokens · Edit"
# Optional: override the role's policies (defaults to a low-privilege
# "Account Settings Read" policy scoped to the account).
# export CLOUDFLARE_TEST_POLICIES='[{"effect":"allow","permission_groups":[{"name":"DNS Read"}],"resources":{"com.cloudflare.api.account.zone.<zone-id>":"*"}}]'

# user-context case (token_type=user) — runs only when this is set
export CLOUDFLARE_USER_API_TOKEN="<parent-user-token>"  # needs "User · API Tokens · Edit"
# export CLOUDFLARE_USER_TEST_POLICIES='[...]'

go test -run TestAcceptance -v
```

The `user` subtest is skipped unless `CLOUDFLARE_USER_API_TOKEN` is set. Both
cases default to the same account-scoped policy, since account-scoped permission
groups are valid in user-owned tokens.

### Releases

Releases are automated. Every push to `main` is analyzed with
[Conventional Commits](https://www.conventionalcommits.org/): the next
[semver](https://semver.org/) is derived from the commit types since the last
tag, the tag is created, and [GoReleaser](https://goreleaser.com) publishes the
cross-compiled binaries and `checksums.txt` to a GitHub Release.

| Commit prefix | Version bump |
| --- | --- |
| `fix:` | patch (`x.y.Z`) |
| `feat:` | minor (`x.Y.0`) |
| `feat!:` / `fix!:` / `BREAKING CHANGE:` footer | major (`X.0.0`) |
| `docs:`, `chore:`, `ci:`, `refactor:`, `test:`, `style:` | no release |

You can also cut a release at any specific version by pushing a `v*` tag
directly (e.g. `git tag v1.0.0 && git push origin v1.0.0`) — that builds and
publishes that exact tag. Use this to seed the first release; subsequent bumps
then follow automatically from commit messages.
