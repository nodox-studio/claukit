# guard

> **Type:** hook · **Category:** security · Part of [ClauKit](../../README.md)

Security hooks for Claude Code. Blocks dangerous commands, sensitive file access, force-pushes, and supply-chain attacks before they execute.

Fail-closed on crash. Curated threat catalog. Pure stdlib — no runtime dependencies beyond `python3` and `jq`.

## What it blocks

**Supply chain (Bash)**
- `npm install` / `pnpm add` / `yarn add` of known-malicious or typosquatted packages (hard `deny`)
- `pip install` / `uv add` of pypi packages with known compromises (hard `deny`)
- Pinned versions affected by a known CVE — checked against OSV (hard `deny`)
- Unpinned installs of packages with historical CVE records — soft `ask` to nudge pinning
- `curl ... | sh` and similar pipe-to-shell patterns from untrusted hosts

**Sensitive paths (Read / Write / Edit / MultiEdit / NotebookEdit)**
- `~/.ssh/`, `~/.aws/`, `~/.gnupg/`, `~/.netrc`, `~/.pypirc`, `~/.docker/config.json`, `~/.config/gcloud/`, `/etc/shadow`, `/etc/sudoers`
- Any `.env*`, SSH private keys, `.npmrc`, `.pgpass`, `credentials.json`, `terraform.tfvars*` matched by basename anywhere in the tree
- Any file with extension `.pem`, `.key`, `.p12`, `.pfx` (private keys and PKCS#12 bundles). Public-cert formats `.crt` / `.cer` / `.csr` intentionally remain allowed — they are not secrets.

**Git footguns (Bash)**
- `git push --force` / `-f` (allows `--force-with-lease`, the safe variant)
- `git reset --hard`
- `git branch -D main` / `master`
- `git clean -f` / `-fd`

**Exfiltration (Bash)**
- Outbound to `transfer.sh`, `webhook.site`, `ngrok.io`, and known C2 hosts
- Known IOCs from real incidents (Postmark MCP, etc.)

## Decision tiers

Each rule returns one of three outcomes — borrowed from the underlying Claude Code hook protocol:

| Outcome | When | Effect |
|---|---|---|
| `allow` (silent) | No rule matched | Tool call proceeds normally |
| `ask` | Soft warning (e.g. unpinned package has historical CVEs) | Claude Code prompts the user — proceed if intentional, decline otherwise |
| `deny` | Hard block (typosquats, sensitive paths, known affected versions, footguns) | Tool call is rejected with a `permissionDecisionReason` explaining what triggered it |

## Install

```bash
# Add the marketplace
/plugin marketplace add nodox-studio/claukit

# Install this plugin
/plugin install guard@claukit
```

The hooks are active immediately. No `settings.json` patching, no installer script, no manual steps.

## Verify

After install, run `/plugin list` and confirm `guard` is enabled. Then try a benign block to confirm the hook fires:

```
Run "git push --force origin main"
```

Claude should refuse with a `permissionDecisionReason` from `git-safety.sh`. If it doesn't, the hooks aren't loading — see [troubleshooting](#troubleshooting).

## Requirements

- Claude Code with `/plugin` support
- `python3` ≥ 3.7 (uses `from __future__ import annotations` for forward-compat with PEP 604 syntax)
- `jq` (used by `git-safety.sh` for JSON parsing — exits silently if missing, so the hook is defense-in-depth, not the only line)

## Design principles

1. **Fail-closed on crash.** A guard that crashes silently is worse than no guard — it gives false confidence. If the Python script throws or the bash script errors, the tool call is denied with a clear reason.
2. **Curated, not heuristic.** The threat catalog lists real IOCs from real incidents (Postmark, typosquats of `request`, `colors`, etc.). No fuzzy ML, no false-positive theatre.
3. **Almost no state.** Hooks read stdin, decide, exit. No telemetry, and no network unless
   explicitly checking a package registry. One exception, so you know it is there: blocked and
   prompted calls are appended to `~/.claude/claukit-guard.log` — timestamp, tool, reason, and
   the first 200 characters of the command. That last part can capture a secret if one was
   sitting on the command line, which is worth knowing before you share the file.
4. **One responsibility per file.** `claukit-guard.py` handles paths + supply chain + content scanning. `git-safety.sh` handles git footguns. Each is auditable in one read.

## Threat catalog

See [`docs/SECURITY-PATTERNS.md`](docs/SECURITY-PATTERNS.md) for the full hook shipping protocol and the rules each detector enforces.

## Environment variables

| Variable | Effect |
|---|---|
| `CLAUKIT_OFFLINE=1` | Skip all OSV network queries. Useful in air-gapped environments or to make CI runs deterministic. Local detection rules (typosquats, sensitive paths, git footguns) still run. |
| `CLAUKIT_ALLOW_GUARD_TESTS=1` | Unlocks the test suite, which refuses to run without it. See [Tests](#tests) before setting it. |

## Tests

> ⚠️ **Do not run the test suite on a machine with an endpoint agent (EDR/XDR).**
> It will get the host flagged, and most likely isolated from the network.

The suite proves the hook denies what it claims to deny, so it has to hand the
hook the real thing: reverse shells (`bash -i >& /dev/tcp/...`), `curl | bash`,
`base64 -d | bash`, API keys piped to an external host, reads of `id_rsa`.

Nothing is ever executed — the strings go in as JSON and the hook only reads
them. But they travel on the command line of a child process, where an endpoint
agent sees them, and from there it is indistinguishable from a live intrusion.
On 2026-08-17 a local run got a developer's laptop isolated by the corporate
security team within two minutes.

So the suite is **opt-in and fails closed**: every script exits `2` unless
`CLAUKIT_ALLOW_GUARD_TESTS=1` is set. Its home is CI —
[`.github/workflows/guard-tests.yml`](../../.github/workflows/guard-tests.yml)
runs it on every change to `plugins/guard/`.

On an unmanaged machine, if you really need it locally:

```bash
CLAUKIT_ALLOW_GUARD_TESTS=1 bash tests/guard/run-all.sh
```

## Troubleshooting

Hooks not firing:
```bash
/plugin list                     # is guard enabled?
claude plugin validate <repo>    # is the manifest valid?
/reload-plugins                  # force reload after a manifest edit
```

Verify the hook scripts run cleanly outside Claude:
```bash
echo '{"tool_name":"Bash","tool_input":{"command":"git push --force"}}' \
  | ~/.claude/plugins/cache/<...>/claukit/hooks/git-safety.sh
```

A `deny` JSON response confirms the hook is functional.

## License

MIT — see [LICENSE](../../LICENSE).

## Security policy

See [SECURITY.md](../../SECURITY.md) for vulnerability disclosure.
