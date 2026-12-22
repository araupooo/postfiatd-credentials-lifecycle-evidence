# Index — 2026-12-23 credentials lifecycle

Pinned postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
Every claim in REPORT.md maps to a pinned citation or a harness case.
Literal-table cases are self-consistency guards labelled
documented-only; citations are source truth for those values
(`harness/model.py`, output in `logs/harness.json` / `logs/harness.log`).
Credentials.cpp, Transactor.h/.cpp, Payment.cpp =
`src/xrpld/app/tx/detail/<name>`; CredentialHelpers.cpp =
`src/libxrpl/ledger/CredentialHelpers.cpp`; CredentialHelpers.h =
`include/xrpl/ledger/CredentialHelpers.h`; Indexes.cpp =
`src/libxrpl/protocol/Indexes.cpp`; Protocol.h, TER.h, TxFlags.h,
LedgerFormats.h, Fees.h = `include/xrpl/protocol/<name>`;
transactions.macro, ledger_entries.macro, features.macro =
`include/xrpl/protocol/detail/<name>`.

| Claim | Source / case | Label |
|---|---|---|
| Three tx types 58-60, delegatable, featureCredentials, fields (S1) | transactions.macro:765-795 (transcribed literals) | documented-only |
| Credentials DefaultYes vs PD/MPTokensV1 DefaultNo (S1) | features.macro:59,61,64 | documented-only |
| Ledger entry ltCREDENTIAL 0x0081, required (incl. sfPreviousTxnID/sfPreviousTxnLgrSeq)/optional fields (S1) | ledger_entries.macro:455-465; bounds_and_type_constants | documented-only |
| Bounds URI 256, type 64, IDs 8, domain creds 10 (S1) | Protocol.h:241,244,247,251; bounds_and_type_constants | documented-only |
| lsfAccepted 0x00010000 (S1) | LedgerFormats.h:204; bounds_and_type_constants | documented-only |
| Generic gate order incl. preflight2/preflightSigValidated, temDISABLED first (S1) | Transactor.h:410-435; amendment_gate_and_preflight_order | verified (checkExtraFeatures-failure branch hypothetical: no credential override) |
| No checkExtraFeatures override, default true (S1) | Transactor.h:375-379; Credentials.cpp has no override | verified |
| Flags mask fixInvalidTxFlags, tfUniversal/Mask (S1) | Credentials.cpp:51-56,197-202,275-280; TxFlags.h:60-63; flag_values, flags_mask_fix_invalid_tx_flags | verified |
| Identity tuple (subject, issuer, type), namespace 'D' (S1) | Indexes.cpp:95,561-569; credential_key_identity | verified (tuple; hashing documented-only) |
| Create preflight order subject/URI/type, zero subject temMALFORMED (S2) | Credentials.cpp:58-86; create_preflight_subject_uri_type_order, create_preflight_bounds | verified |
| Create preclaim tecNO_TARGET then tecDUPLICATE (S2) | Credentials.cpp:88-108; create_preclaim_subject_duplicate_order | verified |
| Create expiration strict >, == passes, before reserve (S2) | Credentials.cpp:122-147; create_apply_expiration_boundary, create_apply_reserve_issuer | verified |
| Issuer reserve accountReserve(owner+1), subject unchecked (S2) | Credentials.cpp:142-147; Fees.h:49-53; create_apply_reserve_issuer, reserve_arithmetic | verified |
| Self-issued born accepted, no subject node (S2) | Credentials.cpp:171-174; create_apply_self_accepted, lifecycle_self_credential | verified |
| Other-subject: subject dir, owner count deferred (S2) | Credentials.cpp:177-188; create_apply_other_unaccepted | verified |
| tecDIR_FULL issuer/subject directory (S2) | Credentials.cpp:156-188; create_apply_dir_full | verified |
| Accept subject = sfAccount, issuer named (S3) | Credentials.cpp:305; transactions.macro:777-784 | verified |
| Accept preflight issuer/type (S3) | Credentials.cpp:282-300; accept_preflight_issuer_type | verified |
| Accept preclaim tecNO_ISSUER/tecNO_ENTRY/tecDUPLICATE order (S3) | Credentials.cpp:302-333; accept_preclaim_order | verified |
| Accept reserve before expiration (S3) | Credentials.cpp:347-364; accept_apply_reserve_subject, accept_apply_expired_deletes | verified |
| Accept expired deletes + tecEXPIRED, delete error passthrough (S3) | Credentials.cpp:358-364; accept_apply_expired_deletes | verified |
| tecEXPIRED deletion persists via reapply, normal path only; tapFAIL_HARD discard + reset-failure exceptions (S3) | Transactor.cpp:1107-1117,1271-1281,1345-1353,1368-1370; accept_apply_expired_deletes | verified |
| Accept flag + issuer -1 / subject +1 (S3) | Credentials.cpp:366-370; accept_apply_success_transfer | verified |
| Delete preflight neither/zero/type (S4) | Credentials.cpp:204-235; delete_preflight_fields | verified |
| Delete defaults absent to sfAccount (S4) | Credentials.cpp:241-242,254-255; delete_defaults_and_preclaim | verified |
| Delete preclaim tecNO_ENTRY (S4) | Credentials.cpp:245-246; delete_defaults_and_preclaim | verified |
| Delete permission matrix, third party expired only (S4) | Credentials.cpp:263-270; delete_apply_permission_matrix, delete_apply_expired_boundary | verified |
| checkExpired absent=max, strict > (S4,S6) | CredentialHelpers.cpp:30-39; check_expired_absent_and_max | verified |
| deleteSLE owner-count release matrix (S5) | CredentialHelpers.cpp:66-123; delete_sle_owner_counts | verified |
| deleteSLE failures tecNO_ENTRY/tecINTERNAL/tefBAD_LEDGER, issuer-first partial mutation, pre-state counts under stated discard assumption (S5) | CredentialHelpers.cpp:66-123; delete_sle_failures | verified (discard assumption stated, not derived) |
| checkFields 1..8 IDs, duplicates (S6) | CredentialHelpers.cpp:125-153; check_fields_array | verified |
| valid() exists/subject/accepted, expiry deferred (S6) | CredentialHelpers.cpp:155-193; valid_credential_ids | verified |
| verifyDepositPreauth expired-first tecEXPIRED (S6) | CredentialHelpers.cpp:360-394; verify_deposit_preauth_expired | verified |
| authorizedDepositPreauth sorted set, missing/duplicate tefINTERNAL, no-match tecNO_PERMISSION; makeSorted dup empty (S6) | CredentialHelpers.cpp:235-274; authorized_deposit_preauth_lookup, verify_deposit_preauth_expired, make_sorted_duplicates | verified |
| validDomain matrix incl. expired+unaccepted-unexpired tecEXPIRED, tecNO_AUTH terminal (S6) | CredentialHelpers.cpp:195-233; valid_domain_matrix | verified |
| verifyValidDomain missing domain tecOBJECT_NOT_FOUND, deletes expired, tecNO_PERMISSION terminal (S6) | CredentialHelpers.cpp:322-358; verify_valid_domain_matrix | verified |
| checkArray empty/too-large/zero/type/duplicate (S6) | CredentialHelpers.cpp:276-318; check_array_domain_credentials | verified |
| Lifecycle create-accept-delete, expire-cleanup, self (S2-S5) | Credentials.cpp:51-373; lifecycle_create_accept_delete, lifecycle_create_expire_third_party_delete, lifecycle_self_credential | verified |
| Exact result-code values (S7) | TER.h:87-173,244,287-359; exact_result_codes | documented-only |
| Constants digest full SHA-256 | harness/model.py CONSTANTS; constants_canonical_sha256_full | verified |
