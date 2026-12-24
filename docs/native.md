# Native CPA plugin

The plugin targets CPA v8.0.63, native ABI 1 and wire schema 10. CPA loads a C shared library. The ABI shim is adapted from Willxup/cpa-plugin-usage-keeper under the [MIT license](native-bridge-LICENSE).

## Build and configure

Use Go 1.23+, CGO and a C compiler matching the target libc. Alpine requires musl. For Linux on amd64, run the following from the repository root.

```sh
CGO_ENABLED=1 GOOS=linux GOARCH=amd64 go build -tags native -buildmode=c-shared -o public-enrollment.so .
```

Install the library through CPA’s native plugin loader. The plugin accepts seven string settings. Three are required.

```yaml
listen: "0.0.0.0:8318"                        # default
public_origin: "https://enroll.example.com"
cpa_url: "http://127.0.0.1:8317"              # default
management_key_file: "/run/secrets/cpa-management-key"
state_dir: "/var/lib/cpa-enrollment"
operator_name: "Example Operator"              # optional
webhook_url: ""                               # optional, empty disables delivery
```

| Required field | What to set |
| --- | --- |
| `public_origin` | Exact lowercase HTTPS origin. Omit the default port, trailing slash, path, credentials, query and fragment. |
| `management_key_file` | Absolute path to a mounted key file (`0600`). Keep the key itself out of configuration. |
| `state_dir` | Absolute path to a private writable directory (`0700`) separate from CPA’s auth files. Only one process may own it. |

Proxy HTTPS requests to the enrollment listener and restrict direct access. Keep `cpa_url` private. The operator is responsible for network isolation. Use trusted HTTPS for management outside an isolated network.

`operator_name` appears as plain text and defaults to “Not specified”. Choose a name visitors recognize. The service does not verify it. Set `webhook_url` only to a trusted [HTTPS notification destination](webhooks.md).

Empty configuration allows metadata discovery without starting a listener. Nonempty configuration validates and binds synchronously. CPA receives any errors. Identical live configuration is a no-op. Changes to any of the seven settings require a CPA restart. The key file is read only at startup.

CPA controls enablement and accepts the host fields `enabled`, `priority` and `store`. The plugin retains the required `management_api` capability and exposes configuration without registering dashboard menus, routes or public resources.

## Replacement and recovery

**The first upgrade from a build without quiesce requires a controlled CPA restart.** Allow at least 110 seconds for graceful shutdown. Run one instance. Keep the [standalone CLI](architecture.md#standalone-cli) stopped when using the plugin.

On the reference host, subsequent replacements follow this sequence.

1. `plugin.quiesce` stops new requests and session cleanup, closes the listener and drains admitted work. HTTP drain has a 15-second limit within the 105-second total budget. Each admitted save has one 90-second deadline.
2. A drain timeout returns `quiesce_failed` and aborts replacement. On rollback the host cleans up the failed candidate and calls the old image’s `plugin.reconfigure` with its previous settings. The old image rebinds a fresh HTTP server, retaining sessions and outstanding work. Rebind errors go back to CPA. There is no separate `plugin.resume`.
3. A successful replacement can lose sessions. The proxy may briefly return an upstream error. Retired Go shared libraries stay mapped, so repeated replacements consume host memory. Shutdown uses the same bounded drain and retains the stopped runtime if blocked I/O outlives it.

If the browser still has a cookie for a lost session, the server returns `session_lost`. **Reset session to review access** clears only that cookie’s local `.pending` records for that provider, rotates the cookie and CSRF token, and returns to the review page. Reset also works after expiry, error, duplicate or operator review. It cannot interrupt saving or verification. Other tabs fetch the shared session after a CSRF change without resending approval.

### Local recovery files

- A SHA-256 hash of the high-entropy session cookie identifies owned files, even after restart. A lost cookie cannot reclaim them. The service never replays credentials.
- Recognized `.pending` files expire **10 minutes** after modification, including uncertain uploads. Cleanup runs at startup, once a second when the adoption lock is free, and before saving. The lock protects active writes from cleanup and reset. Cleanup errors are logged. Reset and save failures also appear in the browser.
- **Legacy `.json` files require manual cleanup.** After 10 minutes they stop blocking pending checks. Neither expiry nor reset deletes them because a misconfigured state directory could overlap CPA’s auth directory. Check CPA inventory and file ownership before removing a confirmed obsolete recovery file.

Neither reset nor local cleanup revokes provider access or undoes a CPA import. See [prototype limits](prototype.md) for handling uncertain results.

## Native checks

```sh
go test -tags native ./...
go test -race -tags native ./...
go vet -tags native ./...
CPA_HOST_SOURCE=/path/to/cpa-v8.0.63 go test -tags native -run 'TestActualCPAHost(Contract|Replacement)$' .
```

The last command tests host metadata, resource registration and two-image replacement and rollback. It uses Go overlays, leaves the host source untouched and needs no deployed CPA. Without `CPA_HOST_SOURCE`, the two host tests skip.
