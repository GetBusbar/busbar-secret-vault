# busbar-secret-vault

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
[![Plugin kind](https://img.shields.io/badge/kind-secret-2ea043)](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

A `kind: secret` plugin that resolves a Busbar secret reference by reading one field of a
[HashiCorp Vault](https://www.vaultproject.io) KV v2 entry, using a pre-obtained `X-Vault-Token`.
Package `busbar-secret-vault`, config alias `vault`. It is **not linked into the default Busbar 1.6.0
binary**: you install it as a signed plugin tarball.

| kind | alias | former names | cdylib crate | version | license |
|---|---|---|---|---|---|
| `secret` | `vault` | `vault`, `busbar-hashicorp-vault` | `busbar-secret-vault-plugin` | 1.6.0 | Apache-2.0 |

## Why

In Busbar's config, every secret value is a secret **reference**, never a literal: a provider `api_key`,
`auth.signing_key`, the admin token, a TLS `cert`, `key` or `client_ca`. The default build links the
`{ env: VAR }` and `{ file: /path }` forms. This plugin adds `{ module: vault, settings: {...} }`, which
reads the reference from a live Vault server through the same signed-plugin trust pipeline. Use it when
key material must not sit in an environment variable or a file on disk.

## Installation and enabling (Busbar 1.6.0)

Put the signed tarball (`busbar-secret-vault-<version>-<target>.tar.gz`) in Busbar's plugin directory and
turn plugin loading on:

```yaml
plugins:
  enabled: true
  dir: plugins
```

First-party tarballs are verified automatically at load through Busbar's release trust chain: ECDSA P-256
root keys embedded in the binary sign a keys document, which names the signer of a release manifest. For
each plugin, that manifest lists the SHA-256 of the tarball's canonical plugin manifest, which in turn binds
the SHA-256 of the plugin library. No extra trust configuration is needed. To check the install offline:

```sh
busbar --list-plugins   # reads tarball manifests and trust status; never loads plugin code
busbar --validate       # offline checks of config, plugin artifacts and trust
```

Neither command proves that the plugin opens or that Vault is reachable. A `--validate` exit code of 0
means only that the offline checks passed.

See [`docs/plugins.md`](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md) for plugin
loading and trust, and [`docs/verify.md`](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md)
for verifying release artifacts (`docs/verify.md` in the Busbar source tree at the 1.6.0 release).

## Configuration

The top-level `secrets:` map carries the module's open-time settings, keyed by its alias. Any secret field
in the config can then reference it:

```yaml
plugins:
  enabled: true
  dir: plugins

secrets:
  vault:
    module: vault                                     # required: the plugin's alias or a former name
    settings:
      addr: "https://vault.internal:8200"             # its host and port are the endpoint Busbar admits
      token: { env: VAULT_TOKEN }                     # a secret reference, never a literal

# Any secret field, for example a provider's api_key:
#   api_key: { module: vault, settings: { path: "kv/data/openai#api_key" } }
#   api_key: { module: vault, settings: { path: "kv/data/openai", field: "api_key" } }
```

An instance accepts `module`, `settings`, `insecure_transport`, `limits`, and `cache_ttl_s`. Any other
key is refused. There is no separate egress allowlist. The plugin declares `/addr` as its fetch endpoint
setting, so the loader admits that host and port; if the check fails, loading is refused with BUSBAR-3164.
Public addresses are reachable once admitted, whereas private or loopback addresses (such as
`https://vault.internal:8200` on an RFC 1918 IP or `127.0.0.1`) are blocked by default at dial time with
BUSBAR-5051 unless private egress is explicitly allowed (currently via
`outbound.block_private_addresses: false`). A local dev-mode Vault over `http://` also needs
`insecure_transport: { accept: plaintext, reason: "..." }` beside `settings`. See Busbar's
[configuration reference](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md).

### Module settings (`secrets.vault.settings`)

| Setting | Type | Required | Default | Validation and behavior |
|---|---|---|---|---|
| `addr` | string | yes | — | The Vault server URL, e.g. `https://vault.internal:8200`. It must be an `http` or `https` URL that names a host, with no query or fragment; trailing `/` is trimmed. Userinfo is refused because the token is the credential. An `@` after the host, or anywhere in an `addr` that does not parse, is also refused, because it could send the token to the wrong host (write it as `%40`). Refusals never repeat the `addr`. |
| `token` | secret reference | yes | — | Sent as `X-Vault-Token` on every read. Core binds it as a secret handle, and on each read the plugin requests the token from the host without retaining a copy between reads (the host serves it from its own cached/held secret value, so rotating the backing token source takes effect when core refreshes it). A token that resolves empty, or contains a C0 control character other than TAB, or DEL, is refused before the read because it cannot be sent as a header. |
| `ca_cert_pem` | PEM (bound by core as a trust handle) or `null` | no | — | An extra trusted root CA (PEM) for a self-hosted Vault behind a private CA. It is added to the base roots that the host's TLS settings select for that destination (bundled, system, none, or a destination-specific replacement set). It never disables certificate validation. Core validates the PEM and binds it as a trust handle that the read names. |
| `timeout_secs` | integer from 1 to 18446744073709551615 | no | — | **Legacy (pre-1.6).** Still accepted: `open` moves it to the instance's `limits.timeout_ms` (capped at 600000 ms) and drops it from the settings. It is an upper bound, not the effective timeout: each host read or write is bounded by the smallest of that limit, the host's 30-second I/O cap and the remaining call deadline. Without it, the I/O cap and call deadline apply. `0` and `null` are refused. |

Unknown keys are refused, so a typo fails at boot instead of being ignored. `check` and `open` refuse the
same settings. Refusals from the plugin's own checks name the key, for example a missing `addr` or `token`, a
bad `addr` scheme or query, an empty `token`, or a handle out of range. Refusals from the settings JSON parser
report fixed error text with a line and column — never configuration keys or values. The position is where the
parser stopped for malformed JSON. For a setting that is unknown, repeated or of the wrong shape it can be line 1
column 1 wherever the setting is, so check the settings against the table above. Refusals never include
configuration values.

### Reference settings (`{ module: vault, settings: {...} }`)

| Key | Type | Required | Notes |
|---|---|---|---|
| `path` | string | yes | The full Vault v1 API path **including** the KV v2 `data/` segment, e.g. `kv/data/app` for secret `app` on mount `kv/`. That is the API path, not the `vault kv get` form. The plugin never adds a mount or `data/` itself. May end in `#field`; it is split at the **last** `#`. |
| `field` | string | no* | The field to extract. If both are given, `field` wins over a `#field` suffix. |

\*The reference must name a field one way or the other: a `#field` suffix on `path` or an explicit `field`.
A blank `path` or `field`, a non-string `field`, a non-object reference and any other key are refused with
`R_INVALID`.

The request is `GET {addr}/v1/{path}`. The URL is normalised the way any http(s) URL is: `\` becomes `/`,
`.` segments are dropped, `..` removes the segment before it, tabs and newlines are removed, and the
fragment is never sent. An `@` is sent as `%40`, and a `\` in a query as `%5C`, because Busbar refuses to fetch a
URL that holds either. A `path` that would leave `{addr}/v1/`, or that names only that root, is refused
with `R_INVALID`, so the token never goes to anything else on that host. So is a `path` with an encoded
separator (`%2F` or `%5C`) before any query: the URL keeps it encoded, but a proxy in front of Vault could
decode it and route `..%2f..%2fother` out of the API.

## Behavior

### Results and errors

The host enforces its own limit first. The result it hands the plugin is at most 256 KiB, and holds the response
headers and a small fixed header as well as the body. A reply that does not fit, which includes one whose body is
just under 256 KiB, is stopped before its status reaches the plugin and is reported as `F_LIMIT`. A response that
reaches the plugin is checked in this order. Each failure gets its own specific error and is never folded into a
generic "resolve failed":

| Vault answer | Result |
|---|---|
| 404 | `R_NOT_FOUND`: no secret at that path |
| 401 / 403 | `R_DENIED`: check that the token is valid and that its policy grants read on the path |
| 429 | `F_BUSY`, with the backend status as a fact. A `Retry-After` fact is added only when the header is a whole number of seconds that fits `u64` |
| 5xx | `F_UPSTREAM`, with the backend status as a fact |
| body > 1 MiB (1,048,576 bytes) | `F_LIMIT` (the plugin's own cap; the host's limit above normally refuses such a reply first) |
| 3xx | `F_INTERNAL`. Redirects are **not followed**, so the token never goes to a host you did not configure; set `addr` to the address Vault redirects to (e.g. the active node). |
| 206 Partial Content | `F_PROTOCOL`, with the backend status as a fact. The plugin rejects the partial response before parsing the body. |
| other non-2xx | `F_UPSTREAM`, with the backend status as a fact |
| invalid JSON | `F_PROTOCOL` (the path and the error class, with line/column for a scan failure; an invalid escape in the selected string is reported without a position). The check stops after the first complete JSON value, so trailing bytes are ignored. Skipped fields are not fully validated, so some invalid `\u` escapes in them are accepted |
| no `data.data` object | `R_INVALID`: not a KV v2 read; check that the path includes `data/` |
| field absent | `R_NOT_FOUND` |
| field empty or `null` | `R_INVALID`: a secret is never resolved empty |

A string field resolves to its decoded value. A non-string field resolves to its JSON text; arrays and
objects are compacted first. If the token cannot be resolved, the result names the token, not Vault,
because Vault was never asked. Less common token-resolution failures fall back to the SDK's generic error
for their class. Errors for a Vault status (404, 401/403, 429, 5xx, 3xx, 206, other non-2xx) and the
in-plugin body-cap error name the requested path and the request URL. Errors about the response body
(invalid JSON, no `data.data` object, a missing, empty or `null` field) name the path but not the URL;
those about the field also name the requested field. Transport errors name only the request URL, or fall
back to the SDK's generic error for their class. No error includes the token, the secret material, Vault's response
body or the names of the other fields a secret holds.

### Lease

When Vault's response has a positive whole-number top-level `lease_duration` that fits `u64`, the plugin
passes it to core as the lease of that read. Only core turns it into a cache expiry. On `secrets.<name>`,
`cache_ttl_s` defaults to 300 seconds: a positive lease is capped to `min(lease, cache_ttl_s)`, and a lease
of `0` (normal for KV v2), a missing lease, a non-integer lease, or one too large for `u64` means no lease
is stated and core caches the resolved value for `cache_ttl_s` (300 s by default). Set `cache_ttl_s` on
the `secrets.<name>` entry to tune how quickly KV v2 rotations and revocations take effect.

### Host I/O

The plugin opens no sockets, does no TLS, and keeps no timers, caches or retries. Its one read goes through
the host's HTTP fetch. `check` declares the one endpoint the config will fetch (`{addr}/v1/`, egress purpose
`operator-infrastructure`) so core can approve it before any read. A read that cannot finish immediately
returns pending, and the host calls the plugin again when it can. Each host read or write is bounded by
the smallest of the instance's `limits.timeout_ms` (when set), the host's 30-second I/O cap and the
remaining call deadline.

### Scope

Exactly one Vault auth method: a pre-obtained token sent as `X-Vault-Token`. AppRole and Kubernetes login
flows are not implemented.

## Security

- **Fail-closed.** Unknown settings, a malformed `addr`, an `addr` with credentials, a path outside
  `/v1/`, redirects, empty or `null` fields, and oversized responses are all refused, never ignored and
  never resolved empty.
- **Credential custody.** The configured token is a core-bound secret handle. For each read, the plugin
  requests the token bytes from the host, sends them and drops them, keeping no copy between reads (the
  host serves the handle from its own held/cached secret value). A legacy
  inline token is held and used for reads only during the boot that migrates it. The token, decoded secret
  values, the settings decode buffer and parser diagnostics are held in buffers that are zeroed when
  released (`SecureVec` / `SecureString`). The token is sent only as the read's `X-Vault-Token` header, and a selected value goes
  straight into the reply.
- **Bounded parsing.** One iterative pass over Vault's response checks the JSON. Only `data.data.<field>`
  and `lease_duration` are collected; every other value is skipped without being copied. Nesting is tracked
  at one bit per level: the first 2,048 levels in a fixed inline stack and deeper levels in heap overflow
  words, so a hostile response cannot multiply memory use. An escaped string is decoded into a zeroed
  buffer. After the plugin parses a complete 2xx body within the size cap, it zeroes 84 KiB of stack
  (21 × 4 KiB frames), whether the parse succeeds, refuses or unwinds. A response refused earlier for its
  status or size is never parsed.
  Settings and references are decoded via the SDK's borrowed JSON reader into zeroed buffers.
- **TLS and egress.** Core owns TLS, egress approval (the `addr` endpoint check and `insecure_transport`) and redirect
  policy. `ca_cert_pem` only adds a root; it never relaxes validation.
- **No unsafe code.** Both crates are `#![forbid(unsafe_code)]`. The exported `busbar_plugin` symbol comes
  from the SDK's `export!` macro.
- **Signed distribution.** Release tarballs are listed in a signed release manifest, and Busbar verifies
  the full trust chain on load. See
  [`docs/verify.md`](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md) (in the Busbar source
  tree at the 1.6.0 release) and
  [`docs/plugins.md`](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md).

Report vulnerabilities through [SECURITY.md](SECURITY.md), not public issues.

## Migrating from earlier releases

`open` accepts settings written for earlier releases and rewrites them to the current form:

- `timeout_secs` becomes the instance's `limits.timeout_ms` (see above).
- An inline string `token` is handed to core, which writes the exact credential bytes to a private (0600)
  file and replaces the value with a file secret reference. Structured references are left unchanged. The
  migration never prints the token. An inline token that is empty or holds a control character other than
  TAB could never be sent as a header, so `check` and `open` refuse it before it is lifted. During that
  converting boot, the plugin keeps the literal and uses it for reads. After that boot, the configured value is a reference. Each read resolves it to the token bytes
  that the plugin sends in `X-Vault-Token`.

See the [Busbar 1.6 migration guide](https://getbusbar.com/docs/migration-1-6/) (`docs/migration-1.6.md`
in the Busbar source tree at the 1.6.0 release).

## Building from source

A Cargo workspace of two crates:

- **`secret-vault/`** (`busbar-secret-vault`, rlib): the Vault KV v2 logic (field addressing, request URL,
  response checking, migration) and the `PLUGIN` header, registered with
  `typed_plugin!(Secret, Vault, former_names: "vault,busbar-hashicorp-vault")`.
- **`secret-vault-plugin/`** (`busbar-secret-vault-plugin`, cdylib): exports that header as `busbar_plugin`
  for loading from `plugins.dir`.

The only Busbar crate either one depends on is `busbar-plugin-sdk`, a git dependency on the tag
recorded in `.busbar-ref` and selected in `Cargo.toml`. `Cargo.lock` records the commit that the tag
resolved to. `rust-toolchain.toml` pins the toolchain.

```sh
cargo build --release --locked -p busbar-secret-vault-plugin   # target/release/libbusbar_secret_vault_plugin.{so,dylib}
cargo test --release --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
```

### Pack and sign

The publisher name `busbar` is reserved for Busbar's first-party release seal. The release pipeline packs
first-party tarballs unsigned and adds the seal separately, with a signed keys document and release
manifest (`busbar-plugin-pack seal`). A tarball signed with `--publisher busbar` cannot be admitted through
`plugins.trust.publishers` (which refuses that name) or `plugins.trust.allow_untrusted`.

To sign your own build, use a publisher name you control. `pack` signs the tarball manifest with the
Ed25519 seed in `$BUSBAR_SIGN_KEY` (64 hex characters). Busbar admits the result once that publisher and its
key are configured under `plugins.trust.publishers` with `busbar-secret-vault` among its allowed plugins:

```sh
BUSBAR_SIGN_KEY="$SIGNING_KEY_HEX" busbar-plugin-pack pack \
    --lib target/release/libbusbar_secret_vault_plugin.so \
    --name busbar-secret-vault --alias vault --kind secret \
    --version 1.6.0 --publisher example \
    --license Apache-2.0 \
    --out busbar-secret-vault-1.6.0-x86_64-linux.tar.gz
```

For local development without a signing key, leave `BUSBAR_SIGN_KEY` unset, use a nonreserved publisher,
and pass `--allow-unsigned` with the same required arguments (`--lib`, `--name`, `--alias`, `--kind`,
`--publisher`, `--out`). Busbar loads the result only under `plugins.trust.allow_untrusted: true`:

```sh
env -u BUSBAR_SIGN_KEY busbar-plugin-pack pack --allow-unsigned \
    --lib target/release/libbusbar_secret_vault_plugin.so \
    --name busbar-secret-vault --alias vault --kind secret \
    --version 1.6.0 --publisher example-dev \
    --out busbar-secret-vault-1.6.0-dev.tar.gz
```

See
[`docs/plugins.md`](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md#signing-and-packaging).

## Tests

- `secret-vault/src/tests.rs`, `secret-vault/src/borrowed_json_tests.rs`: offline unit tests covering
  reference parsing, request URL building, response error classes and their redacted text, the 1 MiB
  body cap, lease extraction, config refusals, migration of legacy settings, and the response and migration
  behavior that must not change.
- `secret-vault/tests/no_abi_names.rs`: the plugin source names no SDK wire paths, so the SDK owns the wire.
  It follows `use` aliases, module imports and re-exports, and refuses globs that would bring a wire name
  into scope.
- `secret-vault/tests/pin_project_lite_policy.rs`: the lockfile resolves `pin-project-lite` ≥ 0.2.19.
- `secret-vault-plugin/tests/wire_golden.rs`, `secret-vault-plugin/tests/rc1_promises.rs`: the plugin's
  wire exchange is checked against [`wire_golden.txt`](secret-vault-plugin/tests/wire_golden.txt), and the
  plugin is run against a fake Vault through the test-only `golden` feature.
- [`testing/conformance/cases.toml`](testing/conformance/cases.toml): conformance cases
  (`busbar.conformance.cases/1`) covering `addr` credential and `@` refusals, secret resolution, and
  former names.

## Contributing and license

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Licensed under [Apache-2.0](LICENSE); see [NOTICE](NOTICE).
