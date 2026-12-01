# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `4.x` | Yes |
| `< 4.0` | No (legacy prototype layout) |

## Reporting a Vulnerability

If you discover a prompt-injection bypass, policy-enforcement flaw, path traversal, or gateway authentication bug in **Agent-IPI Guard**, please report it responsibly:

1. **Do not** open a public GitHub issue containing a live exploit payload against production deployments.
2. Open a private GitHub Security Advisory (or email the maintainers listed in repository metadata) with:
   - Affected version and `defense_mode` (`defense_v3`, `defense_v3_compact`, etc.)
   - Minimal reproducible test case (JSON-RPC message, SDK snippet, or binary sample)
   - Expected security boundary vs. observed behavior
3. We aim to acknowledge reports within **48 hours** and provide a fix + regression test within **7 days** for critical bypasses.

## Scope Notes

- Benchmark datasets under `datasets/` and binary samples under `samples/multimodal_bin/` contain **synthetic test payloads** designed exclusively for offline/sandboxed red-team evaluation.
- Never commit real API keys (`.env`) or production customer credentials to this repository.
