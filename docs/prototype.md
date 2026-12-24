# Prototype limits and recovery

**Before public use**, test each provider with an authorized account behind HTTPS. The automated browser suite simulates external services. Live sign-in, browser POST requests across origins (CORS) and adoption by a deployed CPA still need validation. A successful OPTIONS request alone cannot establish that login works. Test two tabs, reloads, network failures and lost upload responses.

## What the browser handles

A new sign-in requires an explicit **Start**. The browser needs JavaScript, Web Locks and `AbortSignal.timeout`. Clipboard permission is optional.

- **Codex** requests and polls OpenAI device codes in the browser. Go exchanges the approved authorization code and verifier.
- **Kimi Code** requests a device code in the browser. Go checks the token endpoint on each browser-initiated poll. The `verification_uri_complete` link prefills the code. A plain `verification_uri` requires manual entry.
- **Claude Code and Devin** open provider-hosted sign-in pages. Visitors return and paste the confirmation code. Go holds the PKCE verifier and exchanges the code.

For Codex and manual Kimi sign-in, select **Copy code** to unlock the link. If automatic copying fails, copy the code by hand and select **I copied it manually**. Keep the enrollment tab open until CPA confirms the connection.

Long-lived tokens stay server-side. Go uses fixed provider endpoints and refuses redirects. It decodes Codex and Kimi JWT claims from HTTPS token responses without checking signatures, issuer or audience. CPA owns refresh. The service has no token-upload API, background polling scheduler or proxy rotation.

## Sessions and tabs

| Window | Behavior |
| --- | --- |
| 15 minutes from session creation | Fixed authorization window. Activity never extends it. After expiry the service rejects new starts, code creation results, polls and approvals. Admitted work can finish. |
| 45 seconds | A device-code creation reservation keeps other tabs from starting the same request. A lost response may leave a provider code active. Creation is never retried automatically. |
| 5 minutes | Terminal results stay available after completion. Expired unfinished sessions remain for five minutes after the authorization deadline. Active saves survive pruning. |

Each provider uses a [separate secure session cookie](architecture.md#links-and-sign-in). POST requests require the exact HTTPS Origin and JSON. Session mutations also check CSRF. When server state is missing, an explicit reset relies on Origin and JSON because the old CSRF token is unavailable. Reset rotates both cookie and CSRF and creates no provider code.

Web Locks coordinate session creation and reset across tabs. A stale CSRF token triggers a fresh session read. The browser never replays the old approval into the changed session or stores it in localStorage.

The server caps sessions at 2,048 and can evict the oldest idle session to admit another. Some rate limits use the immediate peer address, which can be the reverse proxy. Add abuse protection and per-client limits at the proxy.

## Polling and connection loss

Visible tabs normally check status every three seconds. The minimum device poll interval is three seconds for Codex and five for Kimi. Longer provider intervals, rate limits, `slow_down` and `Retry-After` delays take precedence. The countdown uses the server deadline and switches to “Checking your sign-in” while a check runs.

Only one tab can hold a Codex poll lease. A pending result releases it and sets the next deadline. If a check goes unconfirmed for 20 seconds, the session requires recovery because the provider may have consumed the approval. Kimi polls run on the server with a seven-second upstream timeout.

Hidden tabs stop automatic status checks and polling. An in-flight request or result delivery can finish. Returning to the tab synchronizes once. After a connection loss, use **Check sign-in status** before trying anything else. The browser briefly retries transient delivery failures and busy responses, then pauses. Session conflicts require synchronization.

## Saving and recovery

- **Concurrency.** Four slots cover Codex, Claude Code and Devin exchanges together. Four separate slots cover Kimi polls. Approved work holds its slot through CPA adoption. One 90-second deadline covers the exchange or poll, waiting for the adoption lock, saving, uploading and verification.
- **Storage.** Only the adoption stage runs one at a time. Go checks local records, syncs a private `.pending` recovery file and checks CPA inventory before a single upload named `<provider>-cpa-<nonce>.json`. Other CPA writers are outside the lock.
- **Identity.** Codex uses account ID and normalized email. Claude Code, Kimi Code and Devin include a `cpa-enroll:v1:<hash>` tag in `note` based on a stable provider ID. An incomparable legacy record blocks the upload. CPA must report the matching file and identity with `source=file` and `adopted=true`. See [identity matching](architecture.md#how-identities-match).
- **Uncertain result.** Ask the operator to check CPA inventory before retrying. The service never reuploads an ambiguous write, including after restart. A matching existing CPA credential returns `duplicate` without a new upload.

A restart or successful plugin replacement can lose in-memory sessions. A surviving cookie then produces `session_lost`. **Reset session to review access** works for missing, expired, failed, duplicate or operator-review sessions. Saving, verifying and completed sessions cannot be reset.

Reset clears only the current provider’s `.pending` files owned by that cookie. Losing the cookie loses that ability. Recognized recovery files expire after 10 minutes, even for uncertain uploads. Legacy `.json` files are preserved for [manual operator cleanup](native.md#local-recovery-files). Storage failures require operator attention. Local cleanup and reset never revoke provider access or undo a CPA import.
