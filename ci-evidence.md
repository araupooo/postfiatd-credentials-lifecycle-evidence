# CI Evidence Archive

Repository: https://github.com/araupooo/postfiatd-credentials-lifecycle-evidence
Evidence directory: `evidence/2026-12-23-credentials-lifecycle/`
Pinned upstream: postfiatorg/postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`

Cited runs executed at commit `22a991844be1c844ef8ba23cedbeef93a9b89947`
(main HEAD before this archive file was added). Adding this file creates a
later commit and triggers a further `evidence` run at that final commit.

## Evidence workflow run (success)

- Workflow: `evidence` (`.github/workflows/ci.yml`), run #2, run ID 51193321444
- URL: https://github.com/araupooo/postfiatd-credentials-lifecycle-evidence/actions/runs/51193321444
- Commit: `22a991844be1c844ef8ba23cedbeef93a9b89947`, Conclusion: Success
- Total duration: 15s; `verify` job: 8s
- Steps (all succeeded): Set up job; Run actions/checkout@v4; Run harness;
  Verify upstream postfiatd pin (fetch + rev-parse HEAD); Verify manifest;
  Tamper detection (one byte must fail verification); Clean-clone check at
  exact commit; Post Run actions/checkout@v4; Complete job.

Earlier run #1 at `c2f788f` also Success (9s).

Ordering note: manifest verification runs after the harness step; the harness
writes only `harness-output.json` at repository root and does not modify
evidence files, so the manifest check verifies committed files as checked
out. Clean-clone step re-clones, checks out exact run commit, reruns harness,
re-verifies manifest.

## Tamper-abort workflow run (expected failure)

- Workflow: `tamper-abort-expected-failure`, dispatched from main, run #1,
  run ID 51193596038
- URL: https://github.com/araupooo/postfiatd-credentials-lifecycle-evidence/actions/runs/51193596038
- Conclusion: Failure (expected), total 14s, job 6s
- Failing step: "Tamper one byte then verify manifest (expected to FAIL)"
- Log lines:

```
Running sha256sum -c MANIFEST.sha256 on tampered copy; nonzero exit expected
REPORT.md: FAILED
INDEX.md: OK
harness/model.py: OK
scripts/verify-upstream-pin.sh: OK
logs/harness.json: OK
logs/harness.log: OK
clean-clone-transcript.txt: OK
sha256sum: WARNING: 1 computed checksum did NOT match
Error: Process completed with exit code 1.
```

## Mutation details

Append one byte (`X`) to copy of `REPORT.md`, then `sha256sum -c MANIFEST.sha256`.

- Committed size 16129 bytes; tampered 16130 bytes.
- Expected SHA-256: `3d50d7738df4fdfc8b221b933f6abd91d4221c4079b5cd28d3b06d64ffb3a89c`
- Altered SHA-256: `cffa867d070a4a8cd544a7ec482ed7a4eb8eac28d32424dc5581a3fcc35b320c`
- Result: `REPORT.md: FAILED`, other six OK, exit code 1.

## Harness result

- 39/39 cases passed, `overall_pass: true`
- Constants digest: `e8921ae8b2a3598cd677c5e62da8e9cff86e9dc79d236a738e0df4ab299eec69`
- Logs: `evidence/2026-12-23-credentials-lifecycle/logs/harness.json`,
  `logs/harness.log`
