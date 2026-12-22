#!/usr/bin/env python3
"""Offline postfiatd credentials lifecycle model.

Pinned postfiatd 0085a1ff885d6a446369cf73a4430f75af22be55.
Tx types/fields: include/xrpl/protocol/detail/transactions.macro:
765-795 (ttCREDENTIAL_CREATE 58, ttCREDENTIAL_ACCEPT 59,
ttCREDENTIAL_DELETE 60, all delegatable, featureCredentials).
Feature: features.macro:61 (Credentials, Supported::yes,
VoteBehavior::DefaultYes). Ledger entry ltCREDENTIAL 0x0081:
ledger_entries.macro:455-465. Bounds: Protocol.h:241 (URI 256),
244 (type 64), 247 (credential IDs array 8), 251 (permissioned
domain credentials array 10). Flag: LedgerFormats.h:204
(lsfAccepted 0x00010000); TxFlags.h:60-63 (tfUniversal,
tfUniversalMask). Generic preflight order (type feature,
checkExtraFeatures, preflight1/flags, specific preflight,
preflight2, preflightSigValidated):
src/xrpld/app/tx/detail/Transactor.h:410-435; default
checkExtraFeatures returns true (Transactor.h:375-379) and the
credential transactors do not override it, so the model's
extra_ok=False branch is hypothetical for credentials. Transactors:
src/xrpld/app/tx/detail/Credentials.cpp:51-373. Helpers:
src/libxrpl/ledger/CredentialHelpers.cpp:30-394 (checkExpired,
removeExpired, deleteSLE, checkFields, valid, validDomain,
authorizedDepositPreauth, makeSorted, checkArray,
verifyValidDomain, verifyDepositPreauth); declarations
include/xrpl/ledger/CredentialHelpers.h:40-113. Credential keylet:
src/libxrpl/protocol/Indexes.cpp:561-569 (namespace CREDENTIAL
'D' at Indexes.cpp:95). Reserve: Fees.h:49-53
(reserve + ownerCount * increment). tecEXPIRED deletion
persistence (normal path only): Transactor.cpp:1278-1373
(reset, then removeExpiredCredentials at 1368-1370; helper
1107-1117); under tapFAIL_HARD the context is discarded first
(Transactor.cpp:1271-1277) and a reset failure replaces the
result before the removal check (Transactor.cpp:1345-1353,
1368-1370), so persistence is not unconditional.
Codes: TER.h:87-173,244,287-359.
Synthetic stdlib model only; it does not execute postfiatd code,
sign or apply a transaction, call RPC, or observe any ledger.
Accounts are labels, balances/reserve settings/close times/
directory success/account existence are inputs, not live-state
claims. Keylet hashing (indexHash), STObject serialization and
signature cryptography are not reproduced; credential identity
is the (subject, issuer, type) tuple the keylet hashes.
Literal-table cases compare transcribed literals against
literals: self-consistency guards only, labelled documented-only
in REPORT.md; citations are source truth.
"""
import hashlib, json, sys

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"
TT_CREATE, TT_ACCEPT, TT_DELETE = 58, 59, 60
LT_CREDENTIAL = 0x0081
MAX_URI, MAX_TYPE = 256, 64          # Protocol.h:241,244
MAX_IDS, MAX_DOMAIN_CREDS = 8, 10    # Protocol.h:247,251
LSF_ACCEPTED = 0x00010000            # LedgerFormats.h:204
TF_UNIVERSAL = 0x80000000 | 0x40000000   # TxFlags.h:60-62
TF_UNIVERSAL_MASK = (~TF_UNIVERSAL) & 0xFFFFFFFF  # TxFlags.h:63
U32_MAX = 0xFFFFFFFF
CODES = {"temMALFORMED": -299, "temINVALID_FLAG": -276,
         "temDISABLED": -273, "temINVALID_ACCOUNT_ID": -268,
         "temARRAY_EMPTY": -253, "temARRAY_TOO_LARGE": -252,
         "tefBAD_LEDGER": -195, "tefINTERNAL": -192,
         "tesSUCCESS": 0, "tecDIR_FULL": 121, "tecNO_ISSUER": 133,
         "tecNO_AUTH": 134, "tecNO_TARGET": 138,
         "tecNO_PERMISSION": 139, "tecNO_ENTRY": 140,
         "tecINSUFFICIENT_RESERVE": 141, "tecINTERNAL": 144,
         "tecEXPIRED": 148, "tecDUPLICATE": 149,
         "tecOBJECT_NOT_FOUND": 160, "tecBAD_CREDENTIALS": 193}
CONSTANTS = {"pin": PIN, "tt_create": TT_CREATE, "tt_accept": TT_ACCEPT,
             "tt_delete": TT_DELETE, "lt_credential": LT_CREDENTIAL,
             "max_uri": MAX_URI, "max_type": MAX_TYPE,
             "max_ids": MAX_IDS, "max_domain_creds": MAX_DOMAIN_CREDS,
             "lsf_accepted": LSF_ACCEPTED, "tf_universal": TF_UNIVERSAL,
             "tf_universal_mask": TF_UNIVERSAL_MASK, "codes": CODES}
EXPECTED_CONSTANTS_SHA256 = "e8921ae8b2a3598cd677c5e62da8e9cff86e9dc79d236a738e0df4ab299eec69"

CASES = []
def case(name, expected, got):
    CASES.append({"case": name, "expected": expected, "got": got,
                  "pass": expected == got})

# --- generic gate / flags -------------------------------------------------
def invoke_preflight(feature_on=True, extra_ok=True, bad_flags=False,
                     specific="tesSUCCESS", preflight2="tesSUCCESS",
                     sig_validated="tesSUCCESS"):
    # Transactor.h:419-434: feature, checkExtraFeatures, preflight1
    # (flags), specific preflight, preflight2, preflightSigValidated.
    # extra_ok=False is hypothetical here: credential transactors do
    # not override checkExtraFeatures (default true, Transactor.h:
    # 375-379).
    if not feature_on:
        return "temDISABLED"
    if not extra_ok:
        return "temDISABLED"
    if bad_flags:
        return "temINVALID_FLAG"
    if specific != "tesSUCCESS":
        return specific
    if preflight2 != "tesSUCCESS":
        return preflight2
    return sig_validated

def flags_mask(fix_invalid_tx_flags):
    # Credentials.cpp:55,201,279: 0 means allow any flags.
    return TF_UNIVERSAL_MASK if fix_invalid_tx_flags else 0

def flag_rejected(tx_flags, fix_invalid_tx_flags):
    mask = flags_mask(fix_invalid_tx_flags)
    return bool(tx_flags & mask) if mask else False

# --- reserve --------------------------------------------------------------
def account_reserve(base, increment, owner_count):
    return base + owner_count * increment  # Fees.h:49-53

# --- expiration -----------------------------------------------------------
def check_expired(expiration, close_time):
    # CredentialHelpers.cpp:35-38: absent = u32 max; expired iff now > exp.
    exp = U32_MAX if expiration is None else expiration
    return close_time > exp

# --- CredentialCreate -----------------------------------------------------
def create_preflight(subject_zero=False, uri_len=None, type_len=1):
    # Credentials.cpp:64-83 order: subject, URI, type.
    if subject_zero:
        return "temMALFORMED"
    if uri_len is not None and (uri_len == 0 or uri_len > MAX_URI):
        return "temMALFORMED"
    if type_len == 0 or type_len > MAX_TYPE:
        return "temMALFORMED"
    return "tesSUCCESS"

def create_preclaim(subject_exists=True, duplicate=False):
    # Credentials.cpp:94-105 order: subject exists, duplicate.
    if not subject_exists:
        return "tecNO_TARGET"
    if duplicate:
        return "tecDUPLICATE"
    return "tesSUCCESS"

def create_apply(self_cred=False, expiration=None, close_time=1000,
                 prior=10**9, base=10_000_000, increment=2_000_000,
                 issuer_owner=0, subject_owner=0,
                 issuer_dir_ok=True, subject_dir_ok=True):
    """Return [code, issuer_owner, subject_owner, flags, issuer_node,
    subject_node]. tec returns pre-state counts (no commit), except
    tecEXPIRED credential-deletion persistence handled in accept."""
    # Credentials.cpp:122-147: expiration, then issuer reserve.
    if expiration is not None and close_time > expiration:
        return ["tecEXPIRED", issuer_owner, subject_owner, 0, False, False]
    if prior < account_reserve(base, increment, issuer_owner + 1):
        return ["tecINSUFFICIENT_RESERVE", issuer_owner, subject_owner,
                0, False, False]
    # Credentials.cpp:156-169: issuer directory, issuer owner +1.
    if not issuer_dir_ok:
        return ["tecDIR_FULL", issuer_owner, subject_owner, 0, False, False]
    issuer_owner += 1
    if self_cred:
        # Credentials.cpp:171-174: accepted at birth, no subject node.
        return ["tesSUCCESS", issuer_owner, subject_owner,
                LSF_ACCEPTED, True, False]
    # Credentials.cpp:177-188: subject directory, subject owner unchanged.
    if not subject_dir_ok:
        return ["tecDIR_FULL", issuer_owner - 1, subject_owner,
                0, False, False]
    return ["tesSUCCESS", issuer_owner, subject_owner, 0, True, True]

def credential_key(subject, issuer, cred_type):
    # Indexes.cpp:561-569 hashes this tuple; hashing not reproduced.
    return (subject, issuer, cred_type)

# --- CredentialAccept -----------------------------------------------------
def accept_preflight(issuer_zero=False, type_len=1):
    # Credentials.cpp:285-297 order: issuer, type.
    if issuer_zero:
        return "temINVALID_ACCOUNT_ID"
    if type_len == 0 or type_len > MAX_TYPE:
        return "temMALFORMED"
    return "tesSUCCESS"

def accept_preclaim(issuer_exists=True, cred_exists=True, accepted=False):
    # Credentials.cpp:309-330 order: issuer, entry, already accepted.
    # Subject is sfAccount (Credentials.cpp:305), so a credential for a
    # different subject is a different key: cred_exists False.
    if not issuer_exists:
        return "tecNO_ISSUER"
    if not cred_exists:
        return "tecNO_ENTRY"
    if accepted:
        return "tecDUPLICATE"
    return "tesSUCCESS"

def accept_apply(expiration=None, close_time=1000, prior=10**9,
                 base=10_000_000, increment=2_000_000,
                 issuer_owner=1, subject_owner=0, delete_err="tesSUCCESS",
                 fail_hard=False, reset_err="tesSUCCESS"):
    """Return [code, issuer_owner, subject_owner, flags, deleted].
    Credentials.cpp:347-373: subject reserve, expiration (delete +
    tecEXPIRED), accept flag, issuer -1, subject +1. The expired
    deletion persists only on the normal Transactor reapply path
    (Transactor.cpp:1368-1370): under tapFAIL_HARD the context is
    discarded before that branch (1271-1277), and a reset failure
    replaces the result before the removal check (1345-1353), so
    either way the deletion does not persist and counts are
    pre-state. A delete_err passthrough likewise returns pre-state
    counts, assuming the failure result does not commit any
    partial in-context deleteSLE mutation (see delete_sle)."""
    if prior < account_reserve(base, increment, subject_owner + 1):
        return ["tecINSUFFICIENT_RESERVE", issuer_owner, subject_owner,
                0, False]
    if check_expired(expiration, close_time):
        if delete_err != "tesSUCCESS":
            return [delete_err, issuer_owner, subject_owner, 0, False]
        if fail_hard:
            return ["tecEXPIRED", issuer_owner, subject_owner, 0, False]
        if reset_err != "tesSUCCESS":
            return [reset_err, issuer_owner, subject_owner, 0, False]
        # deleteSLE on unaccepted: issuer owner -1 (helpers 108).
        return ["tecEXPIRED", issuer_owner - 1, subject_owner, 0, True]
    return ["tesSUCCESS", issuer_owner - 1, subject_owner + 1,
            LSF_ACCEPTED, False]

# --- CredentialDelete / deleteSLE -----------------------------------------
def delete_preflight(subject=None, issuer=None, type_len=1):
    # Credentials.cpp:207-232: neither, zero, type. None = absent,
    # "zero" = present-but-zero account id.
    if subject is None and issuer is None:
        return "temMALFORMED"
    if subject == "zero" or issuer == "zero":
        return "temINVALID_ACCOUNT_ID"
    if type_len == 0 or type_len > MAX_TYPE:
        return "temMALFORMED"
    return "tesSUCCESS"

def delete_defaults(account, subject=None, issuer=None):
    # Credentials.cpp:241-242,254-255: absent defaults to sfAccount.
    return [subject if subject is not None else account,
            issuer if issuer is not None else account]

def delete_preclaim(cred_exists=True):
    return "tesSUCCESS" if cred_exists else "tecNO_ENTRY"  # :245-246

def delete_apply(account="third", subject="subj", issuer="iss",
                 expiration=None, close_time=1000, accepted=False,
                 issuer_owner=1, subject_owner=0):
    # Credentials.cpp:263-270: third party only if expired.
    if (subject != account and issuer != account
            and not check_expired(expiration, close_time)):
        return ["tecNO_PERMISSION", issuer_owner, subject_owner, False]
    d = delete_sle(subject=subject, issuer=issuer, accepted=accepted,
                   issuer_owner=issuer_owner, subject_owner=subject_owner)
    return [d[0], d[1], d[2], d[0] == "tesSUCCESS"]

def delete_sle(subject="subj", issuer="iss", accepted=False,
               issuer_owner=1, subject_owner=0, exists=True,
               issuer_account_exists=True, subject_account_exists=True,
               issuer_dir_ok=True, subject_dir_ok=True):
    """CredentialHelpers.cpp:66-123. Return [code, issuer_owner,
    subject_owner, erased, partial_mutation]. Issuer directory
    first (owner -1 iff not accepted or self, :104-110), then
    subject directory for subject != issuer (owner -1 iff
    accepted, :112-117), then erase (:119-122). A subject-side
    failure therefore happens after the issuer entry (and any
    issuer decrement) was already mutated in context:
    partial_mutation records that. Returned counts on any failure
    are pre-state, assuming the failure result (tecINTERNAL /
    tefBAD_LEDGER) does not commit the partial in-context
    mutation; that discard assumption is stated, not modelled
    from Transactor result handling."""
    pre = (issuer_owner, subject_owner)
    if not exists:
        return ["tecNO_ENTRY", *pre, False, False]
    if not issuer_account_exists:
        return ["tecINTERNAL", *pre, False, False]
    if not issuer_dir_ok:
        return ["tefBAD_LEDGER", *pre, False, False]
    # Issuer entry removed in context from here on.
    if subject != issuer:
        if not subject_account_exists:
            return ["tecINTERNAL", *pre, False, True]
        if not subject_dir_ok:
            return ["tefBAD_LEDGER", *pre, False, True]
    if (not accepted) or subject == issuer:
        issuer_owner -= 1
    if subject != issuer and accepted:
        subject_owner -= 1
    return ["tesSUCCESS", issuer_owner, subject_owner, True, False]

# --- validity helpers -----------------------------------------------------
def check_fields(cred_ids):
    # CredentialHelpers.cpp:128-150. None = field absent.
    if cred_ids is None:
        return "tesSUCCESS"
    if len(cred_ids) == 0 or len(cred_ids) > MAX_IDS:
        return "temMALFORMED"
    if len(set(cred_ids)) != len(cred_ids):
        return "temMALFORMED"
    return "tesSUCCESS"

def valid(cred_ids, creds, src="subj"):
    """CredentialHelpers.cpp:162-192. creds: id -> (subject, accepted,
    expiration). Expiration deliberately not checked here (:189)."""
    if cred_ids is None:
        return "tesSUCCESS"
    for h in cred_ids:
        if h not in creds:
            return "tecBAD_CREDENTIALS"
        subject, accepted, _exp = creds[h]
        if subject != src:
            return "tecBAD_CREDENTIALS"
        if not accepted:
            return "tecBAD_CREDENTIALS"
    return "tesSUCCESS"

def valid_domain(domain_exists=True, matches=(), close_time=1000):
    """CredentialHelpers.cpp:196-232. matches: list of None (no cred)
    or (accepted, expiration) per accepted-credentials entry."""
    if not domain_exists:
        return "tecOBJECT_NOT_FOUND"
    found_expired = False
    for m in matches:
        if m is None:
            continue
        accepted, expiration = m
        if check_expired(expiration, close_time):
            found_expired = True
            continue
        if accepted:
            return "tesSUCCESS"
    return "tecEXPIRED" if found_expired else "tecNO_AUTH"

def verify_valid_domain(domain_exists=True, matches=(), close_time=1000):
    """CredentialHelpers.cpp:322-358. Return [code, deleted_expired].
    Expired matching credentials are deleted first (removeExpired)."""
    if not domain_exists:
        return ["tecOBJECT_NOT_FOUND", 0]
    deleted = sum(1 for m in matches
                  if m is not None and check_expired(m[1], close_time))
    for m in matches:
        if m is None or check_expired(m[1], close_time):
            continue
        if m[0]:
            return ["tesSUCCESS", deleted]
    return ["tecEXPIRED" if deleted else "tecNO_PERMISSION", deleted]

def verify_deposit_preauth(cred_ids=None, creds=None, close_time=1000,
                           deposit_auth=False, src="src", dst="dst",
                           preauth_exists=False, cred_pairs=None,
                           preauth_by_creds=False):
    """CredentialHelpers.cpp:360-394. creds: id -> (subject, accepted,
    expiration) for the expired check; cred_pairs: id -> (issuer,
    type) for authorizedDepositPreauth. Expired presented
    credentials are deleted and tecEXPIRED returned before the
    deposit-auth check."""
    creds = creds or {}
    if cred_ids is not None:
        expired = [h for h in cred_ids
                   if h in creds and check_expired(creds[h][2], close_time)]
        if expired:
            return ["tecEXPIRED", len(expired)]
    if deposit_auth and src != dst and not preauth_exists:
        if cred_ids is None:
            return ["tecNO_PERMISSION", 0]
        return [authorized_deposit_preauth(
            cred_ids, cred_pairs or {},
            preauth_by_creds=preauth_by_creds), 0]
    return ["tesSUCCESS", 0]

def authorized_deposit_preauth(cred_ids, cred_pairs,
                               preauth_by_creds=False):
    """CredentialHelpers.cpp:235-261. cred_pairs: id -> (issuer,
    type). A presented ID with no credential object, or a duplicate
    (issuer, type) pair, is tefINTERNAL (:247-253, marked
    LCOV_EXCL / already-checked-in-preclaim in source); otherwise
    the sorted pair set must match a DepositPreauth object, else
    tecNO_PERMISSION (:256-260)."""
    pairs = []
    for h in cred_ids:
        if h not in cred_pairs:
            return "tefINTERNAL"
        pairs.append(cred_pairs[h])
    if len(set(pairs)) != len(pairs):
        return "tefINTERNAL"
    return "tesSUCCESS" if preauth_by_creds else "tecNO_PERMISSION"

def make_sorted(pairs):
    # CredentialHelpers.cpp:263-274: duplicate pair -> empty set.
    if len(set(pairs)) != len(pairs):
        return []
    return sorted(pairs)

def check_array(entries, max_size=MAX_DOMAIN_CREDS):
    """CredentialHelpers.cpp:276-318. entries: (issuer_zero, type_len,
    issuer, type) tuples; duplicate = same (issuer, type)."""
    if len(entries) == 0:
        return "temARRAY_EMPTY"
    if len(entries) > max_size:
        return "temARRAY_TOO_LARGE"
    seen = set()
    for issuer_zero, type_len, issuer, cred_type in entries:
        if issuer_zero:
            return "temINVALID_ACCOUNT_ID"
        if type_len == 0 or type_len > MAX_TYPE:
            return "temMALFORMED"
        if (issuer, cred_type) in seen:
            return "temMALFORMED"
        seen.add((issuer, cred_type))
    return "tesSUCCESS"

def main():
    case("bounds_and_type_constants",
         [58, 59, 60, 129, 256, 64, 8, 10, 65536],
         [TT_CREATE, TT_ACCEPT, TT_DELETE, LT_CREDENTIAL, MAX_URI,
          MAX_TYPE, MAX_IDS, MAX_DOMAIN_CREDS, LSF_ACCEPTED])
    case("flag_values",
         [0xC0000000, 0x3FFFFFFF, 0, 0x3FFFFFFF],
         [TF_UNIVERSAL, TF_UNIVERSAL_MASK, flags_mask(False),
          flags_mask(True)])
    # extra_ok=False is hypothetical for credentials (no
    # checkExtraFeatures override); preflight2/preflightSigValidated
    # run after the specific preflight (Transactor.h:431-434).
    case("amendment_gate_and_preflight_order",
         ["temDISABLED", "temDISABLED", "temINVALID_FLAG",
          "temMALFORMED", "temMALFORMED", "temINVALID_ACCOUNT_ID",
          "tesSUCCESS"],
         [invoke_preflight(feature_on=False, bad_flags=True,
                           specific="temMALFORMED"),
          invoke_preflight(extra_ok=False, bad_flags=True),
          invoke_preflight(bad_flags=True, specific="temMALFORMED"),
          invoke_preflight(specific="temMALFORMED",
                           preflight2="temINVALID_ACCOUNT_ID"),
          invoke_preflight(preflight2="temMALFORMED",
                           sig_validated="temINVALID_ACCOUNT_ID"),
          invoke_preflight(sig_validated="temINVALID_ACCOUNT_ID"),
          invoke_preflight()])
    case("flags_mask_fix_invalid_tx_flags",
         [False, False, True, False, True],
         [flag_rejected(0x00010000, False),
          flag_rejected(TF_UNIVERSAL, True),
          flag_rejected(0x00010000, True),
          flag_rejected(0, True),
          flag_rejected(0xFFFFFFFF, True)])
    case("create_preflight_subject_uri_type_order",
         ["temMALFORMED", "temMALFORMED", "temMALFORMED", "tesSUCCESS"],
         [create_preflight(subject_zero=True, uri_len=0, type_len=0),
          create_preflight(uri_len=257, type_len=0),
          create_preflight(uri_len=10, type_len=65),
          create_preflight(uri_len=10, type_len=10)])
    case("create_preflight_bounds",
         ["tesSUCCESS", "tesSUCCESS", "temMALFORMED", "temMALFORMED",
          "tesSUCCESS", "tesSUCCESS", "temMALFORMED", "temMALFORMED",
          "tesSUCCESS"],
         [create_preflight(uri_len=1), create_preflight(uri_len=256),
          create_preflight(uri_len=0), create_preflight(uri_len=257),
          create_preflight(type_len=1), create_preflight(type_len=64),
          create_preflight(type_len=0), create_preflight(type_len=65),
          create_preflight(uri_len=None)])
    case("create_preclaim_subject_duplicate_order",
         ["tecNO_TARGET", "tecDUPLICATE", "tesSUCCESS"],
         [create_preclaim(subject_exists=False, duplicate=True),
          create_preclaim(duplicate=True), create_preclaim()])
    case("create_apply_expiration_boundary",
         [["tecEXPIRED", 0, 0, 0, False, False],
          ["tesSUCCESS", 1, 0, 0, True, True],
          ["tesSUCCESS", 1, 0, 0, True, True]],
         [create_apply(expiration=999, close_time=1000),
          create_apply(expiration=1000, close_time=1000),
          create_apply(expiration=None, close_time=1000)])
    case("create_apply_reserve_issuer",
         [["tecINSUFFICIENT_RESERVE", 2, 0, 0, False, False],
          ["tesSUCCESS", 3, 0, 0, True, True],
          ["tecEXPIRED", 2, 0, 0, False, False]],
         [create_apply(prior=15_999_999, issuer_owner=2),
          create_apply(prior=16_000_000, issuer_owner=2),
          create_apply(expiration=1, close_time=1000, prior=0,
                       issuer_owner=2)])
    case("reserve_arithmetic",
         [10_000_000, 12_000_000, 30_000_000],
         [account_reserve(10_000_000, 2_000_000, 0),
          account_reserve(10_000_000, 2_000_000, 1),
          account_reserve(10_000_000, 2_000_000, 10)])
    case("create_apply_self_accepted",
         ["tesSUCCESS", 1, 5, LSF_ACCEPTED, True, False],
         create_apply(self_cred=True, subject_owner=5))
    case("create_apply_other_unaccepted",
         ["tesSUCCESS", 1, 5, 0, True, True],
         create_apply(self_cred=False, subject_owner=5))
    case("create_apply_dir_full",
         [["tecDIR_FULL", 0, 0, 0, False, False],
          ["tecDIR_FULL", 0, 0, 0, False, False]],
         [create_apply(issuer_dir_ok=False),
          create_apply(subject_dir_ok=False)])
    case("credential_key_identity",
         [True, False, False, False],
         [credential_key("s", "i", "t") == credential_key("s", "i", "t"),
          credential_key("s", "i", "t") == credential_key("s", "i", "u"),
          credential_key("s", "i", "t") == credential_key("s", "j", "t"),
          credential_key("s", "i", "t") == credential_key("r", "i", "t")])
    case("accept_preflight_issuer_type",
         ["temINVALID_ACCOUNT_ID", "temMALFORMED", "tesSUCCESS",
          "tesSUCCESS"],
         [accept_preflight(issuer_zero=True, type_len=0),
          accept_preflight(type_len=65), accept_preflight(type_len=64),
          accept_preflight(type_len=1)])
    case("accept_preclaim_order",
         ["tecNO_ISSUER", "tecNO_ENTRY", "tecDUPLICATE", "tesSUCCESS"],
         [accept_preclaim(issuer_exists=False, cred_exists=False),
          accept_preclaim(cred_exists=False),
          accept_preclaim(accepted=True), accept_preclaim()])
    case("accept_apply_reserve_subject",
         [["tecINSUFFICIENT_RESERVE", 1, 2, 0, False],
          ["tesSUCCESS", 0, 3, LSF_ACCEPTED, False]],
         [accept_apply(prior=15_999_999, subject_owner=2),
          accept_apply(prior=16_000_000, subject_owner=2)])
    case("accept_apply_expired_deletes",
         [["tecEXPIRED", 0, 0, 0, True],
          ["tesSUCCESS", 0, 1, LSF_ACCEPTED, False],
          ["tefBAD_LEDGER", 1, 0, 0, False],
          ["tecEXPIRED", 1, 0, 0, False],
          ["tefINTERNAL", 1, 0, 0, False]],
         [accept_apply(expiration=999, close_time=1000),
          accept_apply(expiration=1000, close_time=1000),
          accept_apply(expiration=999, close_time=1000,
                       delete_err="tefBAD_LEDGER"),
          # tapFAIL_HARD discards before reapply: no persistence.
          accept_apply(expiration=999, close_time=1000, fail_hard=True),
          # Reset failure replaces tecEXPIRED: removal not reached.
          accept_apply(expiration=999, close_time=1000,
                       reset_err="tefINTERNAL")])
    case("accept_apply_success_transfer",
         ["tesSUCCESS", 2, 4, LSF_ACCEPTED, False],
         accept_apply(issuer_owner=3, subject_owner=3))
    case("delete_preflight_fields",
         ["temMALFORMED", "temINVALID_ACCOUNT_ID",
          "temINVALID_ACCOUNT_ID", "temMALFORMED", "tesSUCCESS",
          "tesSUCCESS"],
         [delete_preflight(), delete_preflight(subject="zero"),
          delete_preflight(issuer="zero", type_len=0),
          delete_preflight(subject="s", type_len=65),
          delete_preflight(subject="s"), delete_preflight(issuer="i")])
    case("delete_defaults_and_preclaim",
         [["me", "me"], ["s", "me"], ["me", "i"], "tecNO_ENTRY",
          "tesSUCCESS"],
         [delete_defaults("me"), delete_defaults("me", subject="s"),
          delete_defaults("me", issuer="i"),
          delete_preclaim(cred_exists=False), delete_preclaim()])
    case("delete_apply_permission_matrix",
         [["tesSUCCESS", 0, 0, True], ["tesSUCCESS", 0, 0, True],
          ["tecNO_PERMISSION", 1, 0, False],
          ["tesSUCCESS", 0, 0, True],
          ["tecNO_PERMISSION", 1, 0, False]],
         [delete_apply(account="iss"), delete_apply(account="subj"),
          delete_apply(account="third", expiration=2000),
          delete_apply(account="third", expiration=999),
          delete_apply(account="third", expiration=None)])
    case("delete_apply_expired_boundary",
         [["tecNO_PERMISSION", 1, 0, False],
          ["tesSUCCESS", 0, 0, True]],
         [delete_apply(expiration=1000, close_time=1000),
          delete_apply(expiration=1000, close_time=1001)])
    case("check_expired_absent_and_max",
         [False, False, True, False, False],
         [check_expired(None, U32_MAX), check_expired(U32_MAX, U32_MAX),
          check_expired(0, 1), check_expired(0, 0),
          check_expired(1000, 1000)])
    case("delete_sle_owner_counts",
         [["tesSUCCESS", 0, 5, True, False],
          ["tesSUCCESS", 3, 4, True, False],
          ["tesSUCCESS", 2, 5, True, False]],
         [delete_sle(accepted=False, issuer_owner=1, subject_owner=5),
          delete_sle(accepted=True, issuer_owner=3, subject_owner=5),
          delete_sle(subject="iss", issuer="iss", accepted=True,
                     issuer_owner=3, subject_owner=5)])
    # Failure counts are pre-state under the stated discard
    # assumption; partial_mutation marks subject-side failures
    # after the issuer entry was already removed in context.
    case("delete_sle_failures",
         [["tecNO_ENTRY", 1, 0, False, False],
          ["tecINTERNAL", 1, 0, False, False],
          ["tefBAD_LEDGER", 1, 0, False, False],
          ["tecINTERNAL", 1, 5, False, True],
          ["tefBAD_LEDGER", 1, 5, False, True],
          ["tefBAD_LEDGER", 3, 5, False, True]],
         [delete_sle(exists=False),
          delete_sle(issuer_account_exists=False),
          delete_sle(issuer_dir_ok=False),
          delete_sle(subject_account_exists=False, subject_owner=5),
          delete_sle(subject_dir_ok=False, subject_owner=5),
          delete_sle(accepted=True, issuer_owner=3, subject_owner=5,
                     subject_dir_ok=False)])
    case("check_fields_array",
         ["tesSUCCESS", "temMALFORMED", "temMALFORMED", "temMALFORMED",
          "tesSUCCESS"],
         [check_fields(None), check_fields([]),
          check_fields(list(range(9))), check_fields([1, 1]),
          check_fields(list(range(8)))])
    creds = {1: ("subj", True, None), 2: ("other", True, None),
             3: ("subj", False, None), 4: ("subj", True, 10)}
    case("valid_credential_ids",
         ["tesSUCCESS", "tecBAD_CREDENTIALS", "tecBAD_CREDENTIALS",
          "tecBAD_CREDENTIALS", "tesSUCCESS", "tesSUCCESS"],
         [valid(None, creds), valid([99], creds), valid([2], creds),
          valid([3], creds), valid([1], creds),
          valid([4], creds)])  # expired: valid() does not check expiry
    case("valid_domain_matrix",
         ["tecOBJECT_NOT_FOUND", "tesSUCCESS", "tecNO_AUTH",
          "tecEXPIRED", "tesSUCCESS", "tecNO_AUTH", "tecNO_AUTH",
          "tecEXPIRED", "tecEXPIRED"],
         [valid_domain(domain_exists=False),
          valid_domain(matches=[(True, None)]),
          valid_domain(matches=[(False, None)]),
          valid_domain(matches=[(True, 999)]),
          valid_domain(matches=[(True, 999), (True, None)]),
          valid_domain(matches=[None]),
          valid_domain(matches=[(False, 2000)]),
          # Unaccepted unexpired match does not mask tecEXPIRED,
          # in either order (CredentialHelpers.cpp:218-232).
          valid_domain(matches=[(True, 999), (False, 2000)]),
          valid_domain(matches=[(False, 2000), (True, 999)])])
    case("verify_valid_domain_matrix",
         [["tecOBJECT_NOT_FOUND", 0], ["tecEXPIRED", 1],
          ["tesSUCCESS", 1], ["tecNO_PERMISSION", 0],
          ["tesSUCCESS", 0], ["tecEXPIRED", 1]],
         [verify_valid_domain(domain_exists=False),
          verify_valid_domain(matches=[(True, 999)]),
          verify_valid_domain(matches=[(True, 999), (True, None)]),
          verify_valid_domain(matches=[(False, None)]),
          verify_valid_domain(matches=[(True, 1000)], close_time=1000),
          verify_valid_domain(matches=[(True, 999), (False, 2000)])])
    case("verify_deposit_preauth_expired",
         [["tecEXPIRED", 1], ["tecEXPIRED", 1], ["tesSUCCESS", 0],
          ["tecNO_PERMISSION", 0], ["tesSUCCESS", 0],
          ["tesSUCCESS", 0], ["tecNO_PERMISSION", 0],
          ["tefINTERNAL", 0], ["tefINTERNAL", 0]],
         [verify_deposit_preauth(cred_ids=[4], creds=creds,
                                 close_time=1000),
          verify_deposit_preauth(cred_ids=[4], creds=creds,
                                 close_time=1000, src="dst", dst="dst",
                                 deposit_auth=True),
          verify_deposit_preauth(cred_ids=[1], creds=creds,
                                 deposit_auth=True, preauth_exists=True),
          verify_deposit_preauth(deposit_auth=True),
          verify_deposit_preauth(deposit_auth=False),
          # Credential-authorized success / no-match / duplicate /
          # missing-object paths through verifyDepositPreauth.
          verify_deposit_preauth(
              cred_ids=[1], creds=creds, deposit_auth=True,
              cred_pairs={1: ("iss", "t")}, preauth_by_creds=True),
          verify_deposit_preauth(
              cred_ids=[1], creds=creds, deposit_auth=True,
              cred_pairs={1: ("iss", "t")}),
          verify_deposit_preauth(
              cred_ids=[1, 5], creds=creds, deposit_auth=True,
              cred_pairs={1: ("iss", "t"), 5: ("iss", "t")},
              preauth_by_creds=True),
          verify_deposit_preauth(
              cred_ids=[1], creds=creds, deposit_auth=True,
              cred_pairs={}, preauth_by_creds=True)])
    case("authorized_deposit_preauth_lookup",
         ["tesSUCCESS", "tecNO_PERMISSION", "tefINTERNAL",
          "tefINTERNAL"],
         [authorized_deposit_preauth([1], {1: ("iss", "t")},
                                    preauth_by_creds=True),
          authorized_deposit_preauth([1], {1: ("iss", "t")}),
          authorized_deposit_preauth([1, 2],
                                     {1: ("iss", "t"), 2: ("iss", "t")},
                                     preauth_by_creds=True),
          authorized_deposit_preauth([1], {},
                                     preauth_by_creds=True)])
    case("check_array_domain_credentials",
         ["temARRAY_EMPTY", "temARRAY_TOO_LARGE",
          "temINVALID_ACCOUNT_ID", "temMALFORMED", "temMALFORMED",
          "tesSUCCESS", "tesSUCCESS"],
         [check_array([]),
          check_array([(False, 1, str(i), "t") for i in range(11)]),
          check_array([(True, 1, "i", "t")]),
          check_array([(False, 65, "i", "t")]),
          check_array([(False, 1, "i", "t"), (False, 1, "i", "t")]),
          check_array([(False, 1, "i", "t"), (False, 1, "i", "u")]),
          check_array([(False, 1, str(i), "t") for i in range(10)])])
    case("make_sorted_duplicates",
         [[], [["a", "t"], ["b", "t"]]],
         [make_sorted([("a", "t"), ("a", "t")]),
          [list(p) for p in make_sorted([("b", "t"), ("a", "t")])]])
    case("lifecycle_create_accept_delete",
         [["tesSUCCESS", 1, 0, 0, True, True],
          ["tesSUCCESS", 0, 1, LSF_ACCEPTED, False],
          ["tesSUCCESS", 0, 0, True]],
         [create_apply(), accept_apply(),
          delete_apply(account="subj", accepted=True, issuer_owner=0,
                       subject_owner=1)])
    case("lifecycle_create_expire_third_party_delete",
         [["tesSUCCESS", 1, 0, 0, True, True],
          ["tecNO_PERMISSION", 1, 0, False],
          ["tesSUCCESS", 0, 0, True]],
         [create_apply(expiration=1500, close_time=1000),
          delete_apply(expiration=1500, close_time=1500),
          delete_apply(expiration=1500, close_time=1501)])
    case("lifecycle_self_credential",
         [["tesSUCCESS", 1, 0, LSF_ACCEPTED, True, False],
          "tecDUPLICATE",
          ["tesSUCCESS", 0, 0, True]],
         [create_apply(self_cred=True),
          accept_preclaim(accepted=True),
          delete_apply(account="iss", subject="iss", issuer="iss",
                       accepted=True, issuer_owner=1, subject_owner=0)])
    case("exact_result_codes",
         [-299, -276, -273, -268, -253, -252, -195, -192, 0, 121, 133,
          134, 138, 139, 140, 141, 144, 148, 149, 160, 193],
         [CODES[k] for k in
          ["temMALFORMED", "temINVALID_FLAG", "temDISABLED",
           "temINVALID_ACCOUNT_ID", "temARRAY_EMPTY", "temARRAY_TOO_LARGE",
           "tefBAD_LEDGER", "tefINTERNAL", "tesSUCCESS", "tecDIR_FULL",
           "tecNO_ISSUER", "tecNO_AUTH", "tecNO_TARGET",
           "tecNO_PERMISSION", "tecNO_ENTRY", "tecINSUFFICIENT_RESERVE",
           "tecINTERNAL", "tecEXPIRED", "tecDUPLICATE",
           "tecOBJECT_NOT_FOUND", "tecBAD_CREDENTIALS"]])
    digest = hashlib.sha256(json.dumps(
        CONSTANTS, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    case("constants_canonical_sha256_full",
         EXPECTED_CONSTANTS_SHA256, digest)
    overall = all(c["pass"] for c in CASES)
    print(json.dumps({"cases": CASES,
                      "constants_canonical_sha256": digest,
                      "overall_pass": overall, "pinned_commit": PIN},
                     indent=2, sort_keys=True))
    print(f"HARNESS {'PASS' if overall else 'FAIL'}: "
          f"{sum(c['pass'] for c in CASES)}/{len(CASES)} cases passed",
          file=sys.stderr)
    return 0 if overall else 1

if __name__ == "__main__":
    sys.exit(main())
