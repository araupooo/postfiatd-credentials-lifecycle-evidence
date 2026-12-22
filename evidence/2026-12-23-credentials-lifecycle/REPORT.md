# Postfiatd credentials lifecycle evidence

Pinned upstream: postfiatorg/postfiatd
`0085a1ff885d6a446369cf73a4430f75af22be55`. All citations are
file:line in that checkout. Path shorthand: Credentials.cpp =
`src/xrpld/app/tx/detail/Credentials.cpp`; CredentialHelpers.cpp =
`src/libxrpl/ledger/CredentialHelpers.cpp`; CredentialHelpers.h =
`include/xrpl/ledger/CredentialHelpers.h`; Transactor.h/.cpp =
`src/xrpld/app/tx/detail/Transactor.h` / `.cpp`; Indexes.cpp =
`src/libxrpl/protocol/Indexes.cpp`; Protocol.h, TER.h, TxFlags.h,
LedgerFormats.h, Fees.h = `include/xrpl/protocol/<name>`;
transactions.macro, ledger_entries.macro, features.macro =
`include/xrpl/protocol/detail/<name>`.

Method: source trace plus an executable offline model
(`harness/model.py`, 39 cases, unedited output in `logs/`:
`logs/harness.json` is the full JSON output; `logs/harness.log`
is the single unedited PASS summary line the harness writes to
stderr, so it is thin by construction).
[FAKTA] = directly in cited source; [ESTIMASI] = modelled or
reported number, not measured on a live network; [ANALISIS] =
interpretation. Literal-table cases are self-consistency guards
labelled documented-only in INDEX.md; citations are source truth
for those values. Synthetic reserve settings in the harness
(base 10,000,000, increment 2,000,000 drops) are inputs, not
live fee claims [ESTIMASI].

## S1. Types, entry, generic gate

[FAKTA] Three transaction types: ttCREDENTIAL_CREATE 58
(sfSubject and sfCredentialType required, sfExpiration and sfURI
optional), ttCREDENTIAL_ACCEPT 59 (sfIssuer and sfCredentialType
required), ttCREDENTIAL_DELETE 60 (sfSubject and sfIssuer
optional, sfCredentialType required); all delegatable, all gated
on featureCredentials (transactions.macro:765-795).
[FAKTA] The Credentials amendment is Supported::yes with
VoteBehavior::DefaultYes (features.macro:61), unlike
PermissionedDomains and MPTokensV1 (DefaultNo, features.macro:
59,64); DefaultYes is a voting default, not proof of activation
on any network [ANALISIS].
[FAKTA] The ledger entry is ltCREDENTIAL 0x0081 with sfSubject,
sfIssuer, sfCredentialType, sfIssuerNode, sfPreviousTxnID and
sfPreviousTxnLgrSeq required (soeREQUIRED) and sfExpiration,
sfURI, sfSubjectNode optional (ledger_entries.macro:455-465;
sfPreviousTxnID/sfPreviousTxnLgrSeq at 463-464). There is no soeDEFAULT field in
the entry template; the accepted flag is lsfAccepted
0x00010000 (LedgerFormats.h:204), written via sfFlags.
[FAKTA] Bounds: maxCredentialURILength 256 (Protocol.h:241),
maxCredentialTypeLength 64 (Protocol.h:244),
maxCredentialsArraySize 8 (Protocol.h:247),
maxPermissionedDomainCredentialsArraySize 10 (Protocol.h:251).
[FAKTA] Generic preflight order is type feature, then
checkExtraFeatures, then preflight1 (flags), then the specific
preflight, then preflight2, then preflightSigValidated
(Transactor.h:410-435; preflight2/preflightSigValidated at
431-434); a disabled type feature returns temDISABLED before any
credential-specific check. The credential transactors do not
override checkExtraFeatures, whose default returns true
(Transactor.h:375-379), so there is no extra-feature gate beyond
featureCredentials [FAKTA]; the harness model's
checkExtraFeatures-failure branch is therefore hypothetical for
credentials, exercised only to pin the generic order [ANALISIS].
[FAKTA] All three getFlagsMask implementations return
tfUniversalMask when fixInvalidTxFlags is enabled and 0 (allow
any flags) otherwise (Credentials.cpp:51-56,197-202,275-280).
tfUniversal is tfFullyCanonicalSig | tfInnerBatchTxn
(0xC0000000) and tfUniversalMask is its complement 0x3FFFFFFF
(TxFlags.h:60-63), so with the fix enabled any non-universal flag
is rejected in preflight1, before the specific preflight.
[FAKTA] Credential identity is the (subject, issuer, type)
tuple: keylet::credential hashes exactly those three under
LedgerNameSpace::CREDENTIAL ('D') (Indexes.cpp:95,561-569).
Hashing itself is documented-only in this pack; the harness
models identity as the tuple.

## S2. CredentialCreate

[FAKTA] Preflight order (Credentials.cpp:58-86): zero sfSubject
is temMALFORMED (64-68, notably not temINVALID_ACCOUNT_ID);
then sfURI, if present, must be 1..256 bytes or temMALFORMED
(70-75); then sfCredentialType must be 1..64 bytes or
temMALFORMED (77-83). Expiration is not checked in preflight.
[FAKTA] Preclaim order (Credentials.cpp:88-108): nonexistent
subject account is tecNO_TARGET (94-98); an existing credential
for (subject, sfAccount as issuer, type) is tecDUPLICATE
(100-105). The issuer is always the transaction account; there
is no separate issuer field on create.
[FAKTA] doApply checks expiration first (Credentials.cpp:
122-136): if sfExpiration is present and parentCloseTime is
strictly greater than it, tecEXPIRED; expiration equal to close
time passes. Only then the issuer reserve check
(Credentials.cpp:142-147): prior balance must cover
accountReserve(issuerOwnerCount + 1) = reserve base +
(ownerCount + 1) * increment (Fees.h:49-53), else
tecINSUFFICIENT_RESERVE. The subject's balance and reserve are
not checked at create [FAKTA].
[FAKTA] Storage (Credentials.cpp:149-190): subject, issuer,
type always set; sfURI only if present in the transaction. The
credential is inserted into the issuer owner directory
(sfIssuerNode set, tecDIR_FULL on failure) and issuer owner
count increments by 1 (156-169). If subject == issuer, the
credential is born accepted (lsfAccepted set, 171-174) and no
subject directory entry or sfSubjectNode exists. Otherwise it
is inserted into the subject owner directory (sfSubjectNode
set, tecDIR_FULL on failure, 177-188) but the subject owner
count is NOT incremented at create; that increment is deferred
to accept [FAKTA]. [ANALISIS] An unaccepted credential therefore
occupies a subject directory slot while its reserve burden sits
entirely on the issuer.
[FAKTA] A second create with the same (subject, issuer, type)
is tecDUPLICATE even if URI or expiration differ, because
identity excludes both fields (Credentials.cpp:100-105;
Indexes.cpp:561-569). Different type, issuer, or subject is a
different credential.

## S3. CredentialAccept

[FAKTA] The subject is the transaction account; the transaction
names only the issuer (Credentials.cpp:305, transactions.macro:
777-784). Accepting a credential issued to someone else is
therefore not a permission error but a different key lookup.
[FAKTA] Preflight (Credentials.cpp:282-300): zero sfIssuer is
temINVALID_ACCOUNT_ID (285-289); type must be 1..64 bytes or
temMALFORMED (291-297).
[FAKTA] Preclaim order (Credentials.cpp:302-333): nonexistent
issuer account is tecNO_ISSUER (309-313); missing credential is
tecNO_ENTRY (315-322); already-accepted (lsfAccepted set,
including self-issued credentials accepted at birth) is
tecDUPLICATE (324-330).
[FAKTA] doApply order (Credentials.cpp:335-373): subject
reserve first, prior balance must cover
accountReserve(subjectOwnerCount + 1) or
tecINSUFFICIENT_RESERVE (347-352); then expiration: an expired
credential is deleted via deleteSLE and the transaction returns
tecEXPIRED, or the delete error if deletion itself fails
(358-364); then lsfAccepted is set and owner counts transfer,
issuer -1 and subject +1 (366-370). Reserve is checked before
expiration, so an expired credential with an under-reserved
subject returns tecINSUFFICIENT_RESERVE and is not deleted by
that transaction [ANALISIS, from branch order].
[FAKTA] On the normal apply path the tecEXPIRED deletion
persists despite the failure result: Transactor collects deleted
ltCREDENTIAL entries on tecEXPIRED, resets the context, then
re-deletes them via removeExpiredCredentials
(Transactor.cpp:1278-1281,1292,1339-1341,1368-1370; helper at
Transactor.cpp:1107-1117). Persistence is not unconditional:
under tapFAIL_HARD a tec result discards the context before that
reapply branch is reached, so nothing persists
(Transactor.cpp:1271-1277), and if the context reset itself
fails its result replaces tecEXPIRED before the
removeExpiredCredentials check, so the removal is not reached
(Transactor.cpp:1345-1353,1368-1370) [FAKTA]. The harness models
both exceptions. Subject to those exceptions, this is a named
exception to the usual tec non-commit behaviour [ANALISIS].
Owner-count effect of that deletion for an unaccepted credential
is issuer -1 (see S5). A deleteSLE error passthrough (above)
returns pre-state owner counts in the model, assuming the
failure result does not commit any partial in-context mutation
(see S5) [ANALISIS].

## S4. CredentialDelete

[FAKTA] Preflight (Credentials.cpp:204-235): neither sfSubject
nor sfIssuer present is temMALFORMED (210-216); a present-but-
zero subject or issuer is temINVALID_ACCOUNT_ID (219-224); type
must be 1..64 bytes or temMALFORMED (226-232).
[FAKTA] Absent subject and absent issuer each default to the
transaction account in both preclaim and doApply
(Credentials.cpp:241-242,254-255), so a bare delete with only a
type targets the self-issued credential of the sender.
[FAKTA] Preclaim: missing credential is tecNO_ENTRY
(Credentials.cpp:245-246). There is no account-existence check
for subject or issuer on delete.
[FAKTA] Permission (Credentials.cpp:263-270): if the sender is
neither subject nor issuer and the credential is not expired,
tecNO_PERMISSION. Issuer and subject can delete at any time,
accepted or not, expired or not; any third party can delete
only an expired credential [FAKTA]. Expiration uses
checkExpired: absent expiration never expires, and
closeTime == expiration is not yet expired (CredentialHelpers.
cpp:30-39), so third-party cleanup opens one second after the
expiration timestamp [ANALISIS].

## S5. deleteSLE and reserve release

[FAKTA] credentials::deleteSLE (CredentialHelpers.cpp:66-123)
returns tecNO_ENTRY for a null credential (72-73), tecINTERNAL
if an owner account cannot be retrieved (78-85), tefBAD_LEDGER
if directory removal fails (89-96). It removes the issuer
directory entry and decrements issuer owner count iff the
credential is unaccepted or subject == issuer (104-110); then,
for subject != issuer, removes the subject directory entry and
decrements subject owner count iff accepted (112-117); then
erases the object (119-122). [FAKTA] The issuer side runs first,
so a subject-side tecINTERNAL/tefBAD_LEDGER failure occurs after
the issuer directory entry (and any issuer decrement) was
already mutated in the apply context, with the object not yet
erased. The harness records that as a partial mutation and
returns pre-state owner counts on any deleteSLE failure,
assuming the failure result does not commit the partial
in-context mutation; that discard assumption is stated here and
in the model, not derived from Transactor result handling
[ANALISIS].
[FAKTA] Owner-count summary: unaccepted delete releases issuer
1, subject 0; accepted delete releases issuer 0, subject 1;
self-issued (always accepted) releases the single account 1
exactly once. Combined with S2/S3, the reserve burden moves
issuer -> subject at accept and is released by whoever holds it
at delete [ANALISIS].

## S6. Validity checks elsewhere

[FAKTA] checkExpired (CredentialHelpers.cpp:30-39): expiration
defaults to UINT32_MAX when absent; expired iff closeTime >
expiration, strict. The same strict comparison is used at
create (Credentials.cpp:128) and accept via checkExpired
(Credentials.cpp:358).
[FAKTA] checkFields (CredentialHelpers.cpp:125-153) gates the
sfCredentialIDs field on other transactions: absent is fine;
present must hold 1..8 IDs with no duplicates, else
temMALFORMED. It is called from Payment, Escrow, PayChan and
DeleteAccount preflights (for example Payment.cpp:246).
[FAKTA] credentials::valid (CredentialHelpers.cpp:155-193),
used in preclaim of those transactions (for example
Payment.cpp:393): each presented ID must exist, belong to the
source account as subject, and be accepted, else
tecBAD_CREDENTIALS. Expiration is deliberately not checked
here; the comment at CredentialHelpers.cpp:189 defers it to
doApply.
[FAKTA] verifyDepositPreauth (CredentialHelpers.cpp:360-394)
is the doApply counterpart: presented expired credentials are
deleted (removeExpired, CredentialHelpers.cpp:41-64) and
tecEXPIRED returned before the deposit-auth check, even when
src == dst; then, for a deposit-auth destination, authorization
is by account preauth or by the sorted (issuer, type) credential
set matching a DepositPreauth object
(authorizedDepositPreauth, CredentialHelpers.cpp:235-261;
tecNO_PERMISSION if no match). [FAKTA] Inside
authorizedDepositPreauth, a presented credential ID with no
credential object or a duplicate (issuer, type) pair returns
tefINTERNAL (CredentialHelpers.cpp:247-253, marked
already-checked-in-preclaim / LCOV_EXCL in source), so
tecNO_PERMISSION is only the no-matching-object outcome; the
harness covers credential-authorized success, no-match, missing
object and duplicate pair. makeSorted returns an empty set
on duplicate (issuer, type) pairs (CredentialHelpers.cpp:
263-274).
[FAKTA] Domain membership: validDomain (CredentialHelpers.cpp:
195-233) returns tecOBJECT_NOT_FOUND for a missing
permissioned domain; tesSUCCESS on the first unexpired accepted
credential matching an accepted-credentials entry; tecEXPIRED
if matches exist but all matching credentials are expired (or
expired ones were seen and none accepted); otherwise
tecNO_AUTH. Unaccepted unexpired matches do not authorize and
do not mask an expired match's tecEXPIRED [FAKTA, branch order
218-232]. verifyValidDomain (CredentialHelpers.cpp:322-358) is
the doApply form: a missing permissioned domain is likewise
tecOBJECT_NOT_FOUND (CredentialHelpers.cpp:329-331); otherwise
it deletes expired matching credentials
first, then tesSUCCESS on any remaining accepted match, else
tecEXPIRED if any were deleted, else tecNO_PERMISSION. Note
the different terminal code: tecNO_AUTH in preclaim form,
tecNO_PERMISSION in doApply form [FAKTA].
[FAKTA] checkArray (CredentialHelpers.cpp:276-318) validates
credential arrays for DepositPreauth/PermissionedDomainSet:
empty is temARRAY_EMPTY, over the caller maximum is
temARRAY_TOO_LARGE, zero issuer is temINVALID_ACCOUNT_ID, type
outside 1..64 is temMALFORMED, duplicate (issuer, type) is
temMALFORMED. Same issuer with different types is allowed.

## S7. Result-code map

[FAKTA] Exact values (TER.h): temMALFORMED -299 (87),
temINVALID_FLAG -276 (111), temDISABLED -273 (114),
temINVALID_ACCOUNT_ID -268 (119), temARRAY_EMPTY -253 (140),
temARRAY_TOO_LARGE -252 (141), tefBAD_LEDGER -195 (170),
tefINTERNAL -192 (173), tesSUCCESS 0 (244), tecDIR_FULL 121
(287), tecNO_ISSUER 133 (299), tecNO_AUTH 134 (300),
tecNO_TARGET 138 (304), tecNO_PERMISSION 139 (305),
tecNO_ENTRY 140 (306), tecINSUFFICIENT_RESERVE 141 (307),
tecINTERNAL 144 (310), tecEXPIRED 148 (314), tecDUPLICATE 149
(315), tecOBJECT_NOT_FOUND 160 (326), tecBAD_CREDENTIALS 193
(359). Implicit enum values were counted from the anchored
entries, not assumed.

## What this does not prove

- No live-network behaviour: amendment activation, actual
  reserve base/increment, and parentCloseTime progression on
  any network are not observed; harness balances, close times
  and reserve settings are synthetic inputs [ESTIMASI].
- Keylet hashing (indexHash), STObject serialization, owner
  directory page mechanics beyond tecDIR_FULL, and signature /
  delegation authorization are documented-only, not modelled.
- Invariant checks, RPC handlers (credential lookup by ID),
  and ledger-state iteration over credentials are out of scope.
- The model returns pre-state owner counts on tec/tef failure
  results (except the normal-path tecEXPIRED deletion
  persistence in S3, modelled explicitly with its tapFAIL_HARD
  and reset-failure exceptions); the deleteSLE partial-mutation
  discard assumption (S5) is stated, not proven from Transactor
  result handling. Fee claiming and sequence handling on tec
  are generic Transactor behaviour, not credential-specific
  claims.
- PermissionedDomainSet/Delete and DepositPreauth transaction
  rules themselves are covered only where they consume the
  credential helpers in S6.
