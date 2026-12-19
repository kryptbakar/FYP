# Freeze of detection v2 (20 December 2026)

From this commit until the sealed sets have been run, the agent's collectors, the rules, the
correlation, the thresholds and the scorer do not change ([PREREGISTRATION.md](PREREGISTRATION.md)).

| Part | Frozen as |
|---|---|
| `agent/` | git tree `76e84a356a856d710dfa62a71dcffc005e0b06be` |
| agent binary on the victims (linux/arm64) | SHA-256 `335b383f1f622c065719f2a9a5cd59977f466c96c676eb8202fa66b9bd9203b8` |
| `services/intel-enricher/` | git tree `4ba900c42d937776334ddbac610381bcf6063f2a` |
| its `rules/` (366 run, 16 unsupported, 2 off) | git tree `759086fdbe964d89ca18cc72682e39de44cdb9c4` |
| `v2/attacks.json` | SHA-256 in `split.yaml` |
| benign commands | SHA-256 in `benign.sha256` |

## State on the development set at the freeze

These numbers are from tests the rules were written against. They are not results.

- All 328 tests, recorded over several agent versions, scored with the frozen rules: 253 of 266 valid
  tests detected (95.1%), 69 of 71 techniques, MEDIUM or above 65.8%.
- 120 of them drawn at random, with the frozen agent, through the whole pipeline: 96 of 98 (98.0%);
  empty windows 0 of 24; median time to detect about 8 s.
- 422 valid `benign-dev` commands: 1.7% raise MEDIUM or above, 33.6% any severity.
- Known blind spot: commands a shell carries out itself when they arrive on standard input
  (`set +o history`, `export HISTFILE=...`).

## Planned runs

Each on a fresh clone of the base VM, once: `holdout` on standard input (the headline), `holdout` as
`sh -c`, `caldera` on standard input, `caldera` as `sh -c`, `benign-holdout`.
