# Postfiatd credentials lifecycle evidence pack

CredentialCreate (issuer/subject rules, credential type and URI
bounds, expiration, duplicate detection, reserve/owner-count),
CredentialAccept (accepted flag, reserve transfer issuer to
subject, already-accepted and expired handling), CredentialDelete
(issuer/subject/third-party permission, expired cleanup, reserve
release), and the credential validity helpers used by other
transactions (expiration comparison, accepted requirement,
domain membership, deposit preauthorization), with negative
cases and exact result codes and branch order, at a pinned
commit.
Evidence: `evidence/2026-12-23-credentials-lifecycle/`
(REPORT.md, INDEX.md, harness/model.py,
scripts/verify-upstream-pin.sh, unedited logs, MANIFEST.sha256,
local-copy transcript; the genuine clean-clone check runs in CI,
not in that transcript). CI: harness, upstream pin, manifest,
tamper detection, clean clone; separate tamper-abort
expected-failure workflow.
`ci-evidence.md` at the repository root is a placeholder in this
initial pack: it claims no run IDs or conclusions, and is
completed with the archived CI run evidence (run IDs,
conclusions, key step output, including a run at the final
submitted commit) only after the CI runs complete on the
published repository.
