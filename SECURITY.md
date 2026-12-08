# Security Policy (v3.0)

## Supported versions

| Version | Supported |
|---------|-----------|
| 3.0.x   | ✅ |
| 2.x     | ⚠️ best-effort (upgrade recommended) |
| 1.x     | ❌ |

## What v3 actually enforces

- **Fail-fast CLI**: unknown flags/presets abort instead of being silently ignored.
- **Offensive tools are explicit opt-in** (`--with-offsec`) on every preset.
- **API**: binds `127.0.0.1` by default, Bearer-token auth on all `/api/v1/*`,
  localhost-only CORS, `nosniff`/`DENY` framing headers.
- **Secrets**: stored in `~/.ti-suite/config.json` (mode `0600`), written via
  hidden prompt (`ti-config --set-secret`); `--set` refuses secret-looking keys;
  `ti-enrich` dry-runs redact keys; `ti-config --show` redacts.
- **Network-touching helpers** validate targets (`quick-recon` domain check,
  `webshot` http(s) check, API domain regex).
- **Notifications** build JSON with jq/python — no string-interpolated payloads.
- **Rollback**: `ti-update` snapshots helpers before upgrading; `ti-doctor --purge`
  removes workspaces/configs on decommission.
- **Pinned toolchain**: PD tools by version, pip floors, venv-scoped git-tool deps.

## Known limitations (v3)

1. **Single-user design** — no RBAC, no multi-user isolation.
2. **Local storage unencrypted** — use full-disk encryption for sensitive cases.
3. **Plaintext-at-rest secrets** — protected by `0600` perms only; use a secret
   manager for high-value API keys.
4. **Plain HTTP webhooks** to Slack/Discord by provider design; rotate on leak.
5. **Root install** — the installer needs root; runtime helpers run as your user.
6. **No code signatures** — verify the repo/sha yourself before `sudo`:
   `git clone` from the official repo, review the diff, check `verify-local.sh`.

Suggested mitigations: encrypted volumes, dedicated VMs per investigation,
network egress logging, regular `ti-doctor --verify` + `ti-update`, least-privilege
API tokens, webhook rotation.

## Reporting a vulnerability

**Do NOT open public GitHub issues for security bugs.**

- Preferred: GitHub private vulnerability reporting on this repo, or email
  [security@kalitelligence.dev](mailto:security@kalitelligence.dev).
- Include: description, affected version/commit, impact, reproduction steps,
  PoC if available, suggested fix, contact.
- Expect: acknowledgment within **48h**, initial assessment within **5 business days**,
  coordinated disclosure — please hold public details until a patch ships.
- We credit reporters (or keep you anonymous — your choice).

## Safe-use rules

- Run only against systems you are **authorized** to test.
- Test installs in a disposable VM/container first; never run the installer on
  a production or personal workstation casually (it changes firewall, torrc,
  cron, system packages).
- Respect target ToS and rate limits; prefer `--proxy tor` and modest
  `--parallel` for third-party recon.
- Keep chain of custody: `new-case` scaffolds `evidence/` + hashes; don't mix
  personal browsing with investigation profiles.

## Resources

- [Kali docs](https://www.kali.org/docs/) · [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CIS Benchmarks](https://www.cisecurity.org/benchmark/debian_linux) · [NIST CSF](https://www.nist.gov/cyberframework)

---

**Last updated**: 2026-12-08 · **Policy version**: 3.0
