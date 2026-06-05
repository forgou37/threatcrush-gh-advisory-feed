# ThreatCrush GitHub Advisory Feed

Free ThreatCrush module that polls the public [GitHub Advisory Database](https://github.com/advisories) REST API and emits one `ThreatEvent` per newly published high- or critical-severity security advisory.

No API key required for public advisories (unauthenticated rate limit: 60 requests/hour). Covers npm, pip, Go, Maven, RubyGems, Rust, NuGet, Composer, and more.

## Install

```bash
threatcrush modules install gh-advisory-feed
cd ~/.threatcrush/modules/gh-advisory-feed
npm install
npm run build
```

Or directly from GitHub:

```bash
git clone https://github.com/nullref-ai/threatcrush-gh-advisory-feed.git
cd threatcrush-gh-advisory-feed
npm install
npm run build
```

## Configure

Copy the example config to your ThreatCrush config directory:

```bash
mkdir -p ~/.threatcrush/threatcrushd.conf.d
cp config/example.conf.toml ~/.threatcrush/threatcrushd.conf.d/gh-advisory-feed.conf.toml
threatcrush stop
threatcrush start
```

## Configuration

Defaults are defined in `mod.toml`:

```toml
[module.config.defaults]
enabled = true
poll_interval_seconds = 3600
ecosystem = "all"
min_severity = "high"
# github_token = ""   # optional, raises rate limit to 5000/h
```

**`ecosystem`** — filter by package ecosystem:

| Value | Description |
|-------|-------------|
| `all` | All ecosystems (default) |
| `npm` | JavaScript / Node.js |
| `pip` | Python |
| `go` | Go modules |
| `maven` | Java / Maven |
| `rubygems` | Ruby |
| `rust` | Rust / crates.io |
| `nuget` | .NET |
| `composer` | PHP |
| `actions` | GitHub Actions |
| `swift` | Swift |

**`min_severity`** — minimum severity to emit: `low`, `medium`, `high`, `critical`.

**`github_token`** — optional GitHub personal access token. Add one to raise the rate limit from 60 req/h to 5000 req/h. A fine-grained PAT with no extra scopes is enough.

## Event shape

Each new advisory at or above `min_severity` emits a ThreatEvent:

```json
{
  "module": "gh-advisory-feed",
  "category": "vulnerability",
  "severity": "critical",
  "message": "GHSA-xxxx-xxxx-xxxx: Remote code execution in example-package",
  "details": {
    "ghsa_id": "GHSA-xxxx-xxxx-xxxx",
    "cves": ["CVE-2026-12345"],
    "packages": ["npm/example-package", "pip/example-package"],
    "severity": "critical",
    "url": "https://github.com/advisories/GHSA-xxxx-xxxx-xxxx",
    "published_at": "2026-06-05T00:00:00Z"
  }
}
```

## Notes

- Uses the public `GET /advisories` GitHub REST API endpoint — no authentication required for public data.
- State is persisted across restarts via `ctx.setState` — the module tracks the last seen GHSA ID and only emits new advisories.
- The GitHub Advisory Database is maintained by GitHub Security Lab and community contributors. It includes CVEs and GitHub-assigned GHSA identifiers.

## License

MIT
