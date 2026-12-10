<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-secret-vault

The HashiCorp Vault secret backend as a droppable busbar plugin: a cdylib exporting the secret kind's plugin header. Drop it in the plugins folder, add vault to secrets: with its addr/token settings, and reference secrets as { module: vault, settings: { path: "kv/data/name#field" } }.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `secret` | `vault` | `busbar-secret-vault-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

The first-party, signed `kind: secret` plugin for
[busbar](https://getbusbar.com): resolves a config secret **reference**
against a real [HashiCorp Vault](https://www.vaultproject.io) KV v2
secrets engine over its HTTP API — a genuine client (no mock), reading
one field out of a `kv-v2` entry and authenticating with a pre-obtained
`X-Vault-Token`.

It exports the secret kind's header (via
[`busbar-plugin-abi`](https://github.com/GetBusbar/busbar/tree/main/crates/busbar-plugin-abi))
and is loaded in-process by busbar over the MIN-3 plugin ABI —
compiled in, or `dlopen`'d as a signed cdylib, never a separate process.

### Versioning

This plugin is versioned **independently of busbar** — `v1.6.0` here says
nothing about which busbar release it is. Compatibility with busbar is
stated separately: **requires busbar 1.6.0+** (the release that ships the
secret kind's memory ABI, v2, this crate loads over; 1.6.0 loads no 1.5.x
build of this plugin). Pin both versions
explicitly in production; do not assume they move together.


Every secret value in busbar's config — a provider `api_key`,
`auth.signing_key`, the admin token, a TLS `cert`/`key`/`client_ca` — is a
secret **reference**, not a literal. The `{ env: VAR }` and `{ file: /path }` reference
forms are the env and file secret plugins busbar links in its default build.
This plugin adds a third form, `{ module: vault, settings: {...} }`, so a reference resolves
from a real Vault server through the same signed-plugin trust pipeline —
the plugin you reach for when key material must never sit in an env var
or an on-disk file.

### Design

This repo brings 100% of what it needs — a 2-crate Cargo workspace on the
secret kind's **MIN-3 plugin ABI** (`busbar_plugin_abi`):

- **`secret-vault/`** (crate `busbar-secret-vault`, `forbid(unsafe_code)` outside tests)
  — the sans-IO Vault KV v2 client (field addressing, the request it
  sends, the 1 MiB response cap, and 404/403/5xx error classification)
  and its `PLUGIN` header (`plugin!(Secret, Vault)`). A busbar build that
  compiles the plugin in links this crate and registers that header.
- **`secret-vault-plugin/`** (crate `busbar-secret-vault-plugin`) — the
  thin `cdylib` that exports the same header as `busbar_plugin`, so
  compiled in or dropped in, the host reaches the same plugin.

The plugin never opens a socket, dials or does TLS. Its one read goes
through the host's framed one-shot http exchange over its declared need
(`operator-infrastructure`, the target from `addr`, `ca_cert_pem` as an
extra trusted root); a read that cannot finish now answers PENDING and
the host re-invokes it on the wake. The token is the Statement's one
secret reference: the kernel binds `settings.token` to a secret handle,
and each read resolves it through the bootstrap secret plugins for that
one request; the plugin does not hold it. Error texts
name the path and the URL, never the token or the value.

Auth is deliberately scoped to exactly one Vault auth method: a
pre-obtained token sent as `X-Vault-Token` — Vault's simplest and most
universal scheme, and the right initial surface for a first version.
AppRole/Kubernetes login flows are a natural future extension of
`busbar-secret-vault` itself, not the thin ABI adapter.

## Config

### Module open-time config (`secrets.<alias>.settings`)

| Setting | Required | Default | Notes |
|---|---|---|---|
| `addr` | yes | — | The Vault server address, e.g. `https://vault.internal:8200` (or `http://127.0.0.1:8200` for a local dev-mode server). It must be an `http://` or `https://` URL naming a host, with no query or fragment. Any userinfo is refused (the token is the credential), as is an `addr` with an `@` after the host, which could send the token to the wrong host. A private or loopback Vault (both examples here) is reached only through the instance's `private_reach` (see the example below); without it every read is refused with BUSBAR-5051. |
| `token` | yes | — | The Vault token sent as `X-Vault-Token` on every read. Should be delivered as a secret reference (`{ env: VAULT_TOKEN }`), never a plaintext literal. The kernel binds it as a secret handle, and each read resolves the material through the bootstrap secret plugins (the built-in `env`/`file` forms, or another secret plugin). Material that is empty, or contains a C0 control other than TAB, or DEL, is refused when a read would send it, since it could never be sent as a header. |
| `ca_cert_pem` | no | — | An additional trusted root CA (PEM), layered on top of the built-in public root store — for a self-hosted Vault behind a private CA. Never disables certificate validation. Core validates the PEM and binds it as a trust handle (`$trust`) that the fetch names. |
| `timeout_secs` | no | — | The 1.5.5 HTTP timeout, in whole seconds; at least 1. `open` moves it to this instance's `limits.timeout_ms` (capped at 600000 ms) and drops it from the settings; without it, core's own call timeout applies. The host bounds every resolve by its 30 s call deadline, so a larger value cannot extend it. |

Unknown config fields are rejected — a typo'd or
stray key fails loudly at boot instead of being silently ignored. `check`
and `open` refuse the same settings, naming the key; all
refusals omit configuration values. Parser errors expose only their class and position;
schema errors identify the expected setting or type.

### Per-reference settings (`{ module: vault, settings: {...} }`)

A Vault KV v2 entry commonly holds multiple key/value pairs (e.g.
`kv/data/app` might hold both `password` and `username`), so a reference
must name which field to extract, in one of two equivalent forms:

| Form | Example |
|---|---|
| `#field` suffix on `path` | `{ "path": "kv/data/app#password" }` |
| separate `field` key | `{ "path": "kv/data/app", "field": "password" }` |

If both are given, the explicit `field` key wins. `path` is used
after `{addr}/v1/` — this plugin never prepends a mount or a `data/`
segment itself. As in 1.5.5, the URL is normalised like any http(s) URL: `\` is `/`, `.` segments are dropped and `..` pops the segment before it. A `path` that would leave `{addr}/v1/` is refused INVALID, so the token never goes to anything else on that host. A blank `path`, and any setting other than `path` and
`field`, is refused INVALID.

A 404 (no secret at that path), a 401 or 403 (bad token / missing Vault
policy), a 429 (rate limited; its `Retry-After` seconds are passed on)
and a 5xx (Vault itself unhealthy) each surface as a distinct,
specific error — never collapsed into a generic "resolve failed", and
never an empty `Ok`: an empty field is refused INVALID. A redirect (3xx)
is not followed (the token is never sent to a host the operator did not
configure); the refusal says to point `addr` at the address Vault
redirects to. No refusal quotes Vault's reply (its body, or the names of
the fields a secret holds), the token or the material.

## Differences from 1.5.5

Vault replies are parsed without allocating trees for unrelated fields. This bounds memory amplification from hostile replies while preserving selected values, including JSON rendering of non-string fields. The token and selected values are held in wiped `SecureVec` buffers; the token is sent only as the read's `X-Vault-Token` header, and a selected value is written straight into the reply. The same guarded JSON reader reads the settings. Owned string and rendering buffers wipe on release and growth. The upstream JSON parser (sonic-rs) still owns numeric-token scratch; this change does not claim that upstream parser scratch is globally wiped. Response parse errors expose only a class and position, never response values or sibling field names.

For a pre-1.6 configuration with an inline `token`, the plugin's migration entry asks the host to extract the exact credential bytes to a private file and replace the value with a file secret reference. Structured references remain unchanged. The migration report never prints the token, and runtime token handling remains reference-only.

## Build

Needs a Rust toolchain ([rustup](https://rustup.rs)); `rust-toolchain.toml` pins
the version CI uses. busbar is a pinned git dependency (see
[Dependencies](#dependencies) below).

```sh
cargo build --release -p busbar-secret-vault-plugin   # the dropped-in cdylib: target/release/libbusbar_secret_vault_plugin.{so,dylib}
cargo test --release   # unit tests + the safe-test-host suites (no cdylib path needed)
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

### Dependencies

`busbar-secret-vault` (`secret-vault/`) is a same-repo crate; `secret-vault-plugin`
depends on it as a normal workspace path dependency (`../secret-vault`).

The one [busbar](https://github.com/GetBusbar/busbar) crate either crate
names is `busbar-plugin-abi` (the SDK: `plugin!`, `export!`, the kind traits). The tests take, as the one
dev-dependency, `busbar-plugin-test` (the safe test host; no unsafe). No other plugin is a dependency of any kind; the end-to-end exchange
tests that needed a real transport belong to QA (GetBusbar/busbar #217). The busbar crates are **git
dependencies pinned to one busbar commit**: the `rev` in the root
`Cargo.toml`'s `[workspace.dependencies]` table (the members take it with
`{ workspace = true }`) is field 1 of `.busbar-ref`, and CI checks that the
two agree.
No sibling checkout of busbar is needed to build or test.

### Pack and sign

Once built, the cdylib is packed and signed like any other busbar plugin
— see
[`docs/plugins.md`](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md#signing-and-packaging)
in busbar for the full reference. In short:

```sh
BUSBAR_SIGN_KEY=<signing key> busbar-plugin-pack pack \
    --lib target/release/libbusbar_secret_vault_plugin.so \
    --name busbar-secret-vault --alias vault --kind secret \
    --version 1.6.0 --publisher busbar \
    --license Apache-2.0 \
    --out busbar-secret-vault-1.6.0-x86_64-linux.tar.gz
```

For local development without a signing key, `busbar-plugin-pack pack
--allow-unsigned` produces a tarball busbar loads only under
`plugins.trust.allow_unsigned: true`.

Drop the resulting tarball into busbar's configured `plugins.dir`, add a
`secrets:` entry naming the module's own open-time config (the Vault
address + token), and reference it from any secret field — see
[`docs/plugins.md`](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md#secret-plugins-kind-secret)
for the full `secrets:` wiring reference. Example: enable the plugin and
point `plugins.enabled: true` at a directory containing the tarball, then

```yaml
plugins:
  enabled: true
  dir: plugins

secrets:
  vault:
    private_reach: ["https://vault.internal:8200"]   # a private Vault: its exact origin
    settings:
      addr: "https://vault.internal:8200"
      token: { env: VAULT_TOKEN }

<section>:
  <entry>:
    password: { module: vault, settings: { path: "kv/data/app#password" } }
```

`private_reach` sits beside `settings` and belongs to core, not to the plugin. Busbar refuses
every dial to a private, loopback or cluster address unless the instance lists that exact origin:
`https://host[:port]`, or `http://` on loopback only. A local dev-mode server takes
`["http://127.0.0.1:8200"]` plus the instance's `insecure_transport: { accept: plaintext, reason: "..." }`.
A refused read logs BUSBAR-5051. See busbar's
[configuration reference](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md) (`private_reach`).

`secrets.<alias>` is keyed by the module's alias (`vault`, matching the
signed manifest's `alias` field) and carries the module's own open-time
`settings` — the Vault address and token reference (bound to a secret
handle when the plugin is opened and resolved on each read). A field reference like `<section>.<entry>.password` then names
`{ module: vault, settings: { path } }`, where `path` is the full Vault
v1 API path INCLUDING the KV v2 `data/` segment (exactly what `vault kv
get`/the Vault UI show), with the field to extract named either as a
`#field` suffix (as above) or a separate `field` key — see
[Config](#config) above for both forms.

## Tests

`cargo test` (run at the workspace root, in CI) runs:

- `busbar-secret-vault`'s hermetic unit tests: reference parsing, the request it builds, response error classes and
  safe diagnostics, the body cap, the config refusals and the 1.5.5 migration (`secret-vault/src/tests.rs`), and
  the frozen 1.5.5 response and migration contracts (`secret-vault/src/borrowed_json_tests.rs`);
- `secret-vault/tests/no_abi_names.rs` and `secret-vault/tests/pin_project_lite_policy.rs`: policy checks
  ensuring the plugin source names no SDK wire paths (LR-185) and lockfiles resolve `pin-project-lite >= 0.2.19`;
- `secret-vault-plugin/tests/wire_golden.rs` and `secret-vault-plugin/tests/rc1_promises.rs`: wire-golden
  transcript checks (`secret-vault-plugin/tests/wire_golden.txt`) and release-candidate promise tests driving
  the `golden` host feature;
- `testing/conformance/cases.toml`: conformance data (`busbar.conformance.cases/1`, including R131 source
  scanning, `addr` credential/`@` refusals, secret resolution and migration cases) run by
  `busbar-plugin-conformance` in CI.

The real-Vault and real-transport end-to-end cases belong to QA (GetBusbar/busbar #217).

## License

Licensed **Apache-2.0** ([LICENSE](LICENSE)). Contributions welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). Governed by our
[Code of Conduct](CODE_OF_CONDUCT.md); security issues go through
[SECURITY.md](SECURITY.md), not public issues.
