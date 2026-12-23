# Postfiatd payment channel lifecycle evidence pack

PaymentChannelCreate/PaymentChannelFund/PaymentChannelClaim:
amount/destination/settle-delay/public-key validation,
reserve/owner-count, deposit-authorization checks, claim
signature verification, balance bounds, close/renew flags,
expiration and settle-delay semantics, ledger entry shape,
keylet derivation, feature gates, generic transactor order,
account-delete obligation, exact result codes and branch
order, and negative cases, at a pinned commit.
Evidence: `evidence/2026-12-23-paychan/`
(REPORT.md, INDEX.md, harness/model.py,
scripts/verify-upstream-pin.sh, unedited logs, MANIFEST.sha256,
local-copy transcript; the genuine clean-clone check runs in CI,
not in that transcript). CI: harness, upstream pin, manifest,
tamper detection, clean clone; separate tamper-abort
expected-failure workflow.
`ci-evidence.md` at the repository root archives the completed
CI run evidence: run IDs, conclusions, and the tamper-abort
expected-failure result, including the final-commit run.
