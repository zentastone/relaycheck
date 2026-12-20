# Repository Guide — `zentastone/relaycheck`

## Where things live

| Area | Path |
|---|---|
| CLI & diagnostic engine | `relay_check/` (`cli.py`, `probes.py`, `verdict.py`, `transport.py`, `budget.py`, `redact.py`, `fake_relay.py`) |
| Offline test suite | `tests/test_relay_check.py` |
| Packaging metadata | `pyproject.toml` |
| CI workflows | `.github/workflows/ci.yml` |
| End-user relay-audit skill | `skills/relay-check/SKILL.md` |
| Project verification skill | `.agents/skills/verify/SKILL.md` |

## Verification

Before opening a PR or reporting changes as done, follow [`.agents/skills/verify/SKILL.md`](.agents/skills/verify/SKILL.md) and run:

```bash
/bin/bash .agents/skills/verify/scripts/verify.sh --suite all --evidence-dir "$(mktemp -d "${TMPDIR:-/tmp}/relaycheck-proof.XXXXXX")"
```

Keep all verification traffic on local loopback (`127.0.0.1:0` `FakeRelayServer`) with synthetic placeholder tokens; never commit real keys or touch remote relays during automated verification.
