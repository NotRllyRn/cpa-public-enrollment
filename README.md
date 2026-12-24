# CPA Public Enrollment

Give people a web link to connect their **Codex**, **Claude Code**, **Kimi Code**, or **Devin** account to your CLIProxyAPI (CPA) server. Visitors see who runs the server and agree to share ongoing access and available usage before approving sign-in on their provider’s website.

<p align="center">
  <img src="docs/images/providers.png" width="320" alt="Provider picker at / showing Codex, Claude Code, Kimi Code, and Devin">
  &nbsp;&nbsp;
  <img src="docs/images/review.png" width="320" alt="Codex access review at /codex showing the operator, access terms, and Start button">
</p>
<p align="center">
  <sub>Provider picker (<code>/</code>) and direct <code>/codex</code> access review — light and dark themes follow the browser.</sub>
</p>

## Share a link

Add any path below to your enrollment domain (for example, `https://enroll.example.com/codex`). Share `/` to let someone choose, or share a direct `/<provider>` link to skip the picker and open that provider’s access review page. Visitors select **Start** there to begin sign-in.

| Path | Opens |
| --- | --- |
| `/` | Provider picker (all four providers) |
| `/codex` | Codex access review |
| `/claude` | Claude Code access review |
| `/kimi` | Kimi Code access review |
| `/devin` | Devin access review |

## Run it

Install the [native CPA plugin](docs/native.md) or run the [standalone CLI](docs/architecture.md#standalone-cli). This is a prototype — [review the limits](docs/prototype.md) before sharing your link publicly.

---

**[Click for more details — architecture, setup, and testing →](docs/architecture.md)**
