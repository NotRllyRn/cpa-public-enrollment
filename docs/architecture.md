# How CPA public enrollment works

The [native plugin](#native-plugin) and [standalone CLI](#standalone-cli) serve the same Go application. Both use CPA’s private v8 management API. The plugin targets CLIProxyAPI v8.0.63+ with native ABI 1 and wire schema 10. The reference host is v8.0.63.

**Prototype.** Before public use, read the [security and recovery limits](prototype.md). Live provider sign-in, browser CORS and imports into a deployed CPA still need testing with an authorized account.

## Trust boundaries

```mermaid
flowchart TB
    Browser["Visitor’s browser"] -->|Sign in and approve| Provider["Provider website and API"]
    Browser -->|HTTPS| Proxy["Reverse proxy"]
    subgraph Private["Operator’s private network"]
        Service["Go enrollment service"]
        State["Private recovery directory"]
        CPA["CPA management API"]
        Service -->|Temporary credential| State
        Service -->|Check inventory, upload once, verify| CPA
    end
    Proxy -->|Enrollment routes only| Service
    Service -->|Exchange code or poll Kimi| Provider
    Service -.->|Optional outcome| Hook["Trusted webhook destination"]
```

Only the enrollment page and its endpoints belong behind the public proxy. Keep the listener, management API and key private. The browser handles short-lived codes. Go obtains the long-lived tokens directly from the provider and sends credentials to CPA. There’s no public token-upload endpoint. CPA handles refresh.

## Links and sign-in

`/` shows the four providers. A direct link to `/<provider>` redirects to `/<provider>/` (HTTP 302). For example, `/claude` opens `/claude/`. Each page checks for an existing session at `/<provider>/session`. A new session starts at the access review. Only **Start** requests a device code or creates an authorization link.

| Provider | Mode | Browser | Go service |
| --- | --- | --- | --- |
| Codex | `device-browser` | Requests a device code and polls OpenAI for approval. | Exchanges the approved code and verifier using OpenAI’s device callback. |
| Kimi Code | `device-hybrid` | Requests a device code from Kimi and opens the verification page. | Polls Kimi’s token endpoint when the browser requests a check. |
| Claude Code | `pkce-paste` | Opens claude.ai. The visitor pastes the confirmation code, including any `#state` suffix. | Checks the suffix if present and exchanges the code with the stored PKCE verifier. |
| Devin | `pkce-paste` | Opens app.devin.ai. The visitor pastes the one-time code. | Exchanges the code with the stored PKCE verifier and looks up the user ID. |

Kimi’s `verification_uri_complete` opens with the code filled in. With only `verification_uri`, the visitor enters the code manually. For that flow and Codex, **Copy code** unlocks the sign-in link. If clipboard access fails, copy by hand and select **I copied it manually**.

Claude Code and Devin use provider-hosted pages. Paste the code itself into the enrollment tab. No local callback server is needed.

<p align="center">
  <img src="images/claude-paste.png" width="320" alt="Claude Code sign-in with a link to Anthropic and a field for the confirmation code">
</p>

Each provider has its own session cookie and Content Security Policy (CSP). All cookies use `Secure`, `HttpOnly`, `SameSite=Strict` and `Path=/`. The server checks that the session belongs to the requested provider. The CSP restricts browser fetches via `connect-src`. Sign-in links open in a new tab.

| Page | Cookie | Allowed connections |
| --- | --- | --- |
| `/codex/` | `__Host-enroll` | Same origin and `https://auth.openai.com` |
| `/kimi/` | `__Host-enroll-kimi` | Same origin and `https://auth.kimi.com` |
| `/claude/` | `__Host-enroll-claude` | Same origin only |
| `/devin/` | `__Host-enroll-devin` | Same origin only |

## Setup

Use Go 1.23+ and an HTTPS reverse proxy. Run **one instance**. Choose either the plugin or the CLI. Use a dedicated writable state directory (`0700`) separate from CPA’s credential directory. Mount the management key as a server-only file (`0600`). Use trusted HTTPS for management outside an isolated network. Allow at least 110 seconds for graceful shutdown.

### Native plugin

Build with a C compiler and libc matching the target host.

```sh
CGO_ENABLED=1 go build -tags native -buildmode=c-shared -o public-enrollment.so .
```

Load the library through CPA’s native plugin loader. The build performs no remote installation. Set `public_origin`, `management_key_file` and `state_dir` in the plugin configuration. See [native configuration and lifecycle](native.md) for defaults, optional fields and replacement behavior.

### Standalone CLI

Set these environment variables for the enrollment process. Replace the example hostnames and paths. The public origin must be an exact HTTPS origin with no trailing slash. The client adds `/v8/management` to the private CPA origin.

```sh
export ENROLL_PUBLIC_ORIGIN=https://enroll.example.com
export ENROLL_CPA_URL=http://cpa.internal:8317
export ENROLL_CPA_KEY_FILE=/run/secrets/cpa-management-key
export ENROLL_STATE_DIR=/var/lib/cpa-enrollment  # defaults to ./state

# Optional
# export ENROLL_LISTEN=0.0.0.0:8318  # default
# export ENROLL_OPERATOR_NAME="Example Operator"
# export ENROLL_WEBHOOK_URL=https://hooks.example.com/enrollment
go run .
```

The operator name is public plain text and defaults to “Not specified”. Restart to change settings. Optional [webhooks](webhooks.md) report terminal outcomes without delaying saves.

## Storage and adoption

Go admits up to four code exchanges and four Kimi polls concurrently. Each has one 90-second deadline, including any wait for the adoption lock. Only one save at a time can check and update CPA under that lock.

1. **Save recovery evidence.** Check for a previous pending enrollment, then write and sync a private `.pending` file (`0600`). It contains credential JSON. The distinct extension keeps CPA from treating it as a credential file.
2. **Check for duplicates.** Read `/v8/management/credentials` and recheck local records. A matching CPA credential returns `duplicate` without an upload. A pending match, detectable directory overlap or an identity that cannot be compared safely stops the upload for operator review.
3. **Upload once.** Send the credential to CPA under a fresh name, `<provider>-cpa-<nonce>.json`. If the response is lost, check inventory. Never replay the upload, even after a restart.
4. **Confirm adoption.** Look for the uploaded filename, provider and matching identity with `source=file` and `adopted=true`. Only after confirmation and successful removal of the recovery file does the page report success. An uncertain result requires operator review.

### How identities match

| Provider | Identity for new enrollments |
| --- | --- |
| Codex | ChatGPT account ID **and** normalized email, since a workspace can have several members |
| Claude Code | Account UUID from the token response or profile |
| Kimi Code | `kimi-sub-` plus the token’s `sub`, `user_id` or `uid` |
| Devin | Stable `user_id` from the profile |

CPA v8.0.63 can omit provider-specific IDs from inventory but exposes `note`. Claude Code, Kimi Code and Devin uploads include a `cpa-enroll:v1:<hash>` note derived from the provider and stable ID. Matching uses the tags when both are present. Keep them intact.

For untagged records the service checks comparable IDs or, where supported, email, username or a recognizable label. A legacy record for the same provider with no safe comparison blocks the upload. A label alone cannot confirm adoption. Codex and Kimi JWT claims are decoded without verifying the signature, issuer or audience. The service relies on the provider’s HTTPS response.

**Cleanup applies only to recognized `.pending` files.** They expire after 10 minutes or can be cleared by the owning session’s reset. Legacy `.json` files stop blocking pending checks after 10 minutes. Automatic cleanup and reset preserve them because an overlapping directory could contain live CPA credentials. [Check ownership before manual cleanup](native.md#local-recovery-files).

## Checks

Run from the repository root. CI uses Node.js 24 and Biome 2.6.12.

```sh
gofmt -l .
go vet ./...
go vet -tags native ./...
go test ./...
go test -tags native ./...
node --test browser_test.mjs
npx --yes @biomejs/biome@2.6.12 check web/app.js web/enroll.css browser_test.mjs browser_ui_test.mjs biome.json

go test -race ./...
go test -race -tags native ./...

# Optional locally. Requires Playwright and Chromium.
node --test browser_ui_test.mjs
```

The UI suite runs the Go server over local HTTPS with Playwright and Chromium. Provider and CPA endpoints are simulated. Set `PLAYWRIGHT_MODULE` to an installed module entry if needed and `ENROLL_BROWSER_ARTIFACTS` to save screenshots. [Host integration tests](native.md#native-checks) require CPA source.

| GitHub Actions workflow | Trigger | Checks |
| --- | --- | --- |
| [Quick checks](../.github/workflows/ci-cheap.yml) | Branch pushes touching code, tests, configuration or workflows | Go formatting, vet and tests in both modes, browser logic tests and Biome |
| [Race and browser checks](../.github/workflows/ci-full.yml) | Non-draft PRs touching the same paths, including when marked ready, or manual dispatch | Race tests in both modes, native build and Chromium UI tests |

Documentation-only changes skip both automatic runs.
