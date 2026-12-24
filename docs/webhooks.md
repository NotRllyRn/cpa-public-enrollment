# Enrollment notifications

Set `webhook_url: "https://hooks.example.com/enrollment"` in the [native plugin](native.md) or `ENROLL_WEBHOOK_URL` in the [standalone CLI](architecture.md#standalone-cli). Leave it empty to disable notifications. Restart to apply changes.

Only trusted administrators should set the URL. It stays server-side and can target internal destinations. HTTPS is required. URLs with embedded credentials or fragments are rejected.

## Payload

Discord endpoints at `discord.com/api/webhooks/…` and `discordapp.com/api/webhooks/…` receive a readable message with mentions disabled. Other destinations receive a JSON POST like this one.

```json
{
  "event": "enrollment",
  "provider": "codex",
  "status": "complete",
  "timestamp": "2026-01-01T00:00:00Z",
  "email": "person@example.com"
}
```

| Field | Meaning |
| --- | --- |
| `event` | `enrollment` for server outcomes or `client_failure` for unverified browser reports |
| `provider` | `codex`, `claude`, `kimi` or `devin` |
| `status` | `complete`, `duplicate`, `error`, `operator-review` or `expired` |
| `timestamp` | UTC time of the event |
| `email` | Included only when known. Kimi and Devin omit it. A Devin username is never sent as an email. |
| `error` | Sanitized operation and reason for server failures, or a fixed summary for expiry and browser reports |

A `duplicate` means CPA already had a matching credential. No new upload occurred. Local evidence remains until reset or expiry. Notifications never include raw upstream responses or credential secrets. Treat email as personal data and restrict access and retention. See [token verification limits](prototype.md#what-the-browser-handles).

## Delivery limits

Browser reports describe device creation or polling failures. The server checks Origin, JSON, the session cookie, CSRF and a live matching lease. A report ends the attempt. Clients cannot supply an email, a success status or arbitrary error text. The service queues at most one client notification per second across attempts. A failed approval delivery can leave saving in progress, so it does not trigger a failure report.

The service queues at most one notification per in-memory attempt. One worker handles up to 32 queued events with a three-second request timeout, no redirects and no retries. Full queues drop events. Shutdown cancels delivery and discards pending events.

Webhook failures never block authentication, saves or cleanup. Logs contain only the HTTP status or a generic network error. Destination URLs and response bodies stay out of logs. Notifications do not delete recovery evidence or revoke access.
