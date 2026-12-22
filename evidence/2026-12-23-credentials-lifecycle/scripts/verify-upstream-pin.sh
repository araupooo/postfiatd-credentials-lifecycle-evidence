#!/usr/bin/env bash
# Fetch postfiatd at the pinned commit, verify HEAD, and grep anchor
# symbols as spot checks. The greps below are anchors only: they do
# not verify every line cited in REPORT.md.
set -euo pipefail
PIN=0085a1ff885d6a446369cf73a4430f75af22be55
WORK="$(mktemp -d)"
echo "+ git init $WORK && cd $WORK"
git init -q "$WORK" && cd "$WORK"
echo "+ git remote add origin https://github.com/postfiatorg/postfiatd.git"
git remote add origin https://github.com/postfiatorg/postfiatd.git
echo "+ git fetch --depth 1 origin $PIN"
git fetch -q --depth 1 origin "$PIN"
echo "+ git checkout FETCH_HEAD"
git checkout -q FETCH_HEAD
echo "+ git rev-parse HEAD"
HEAD_SHA="$(git rev-parse HEAD)"
echo "$HEAD_SHA"
test "$HEAD_SHA" = "$PIN"
echo "PIN VERIFIED: HEAD == $PIN"
echo "+ grep -n maxCredentialTypeLength include/xrpl/protocol/Protocol.h"
grep -n "maxCredentialTypeLength" include/xrpl/protocol/Protocol.h
echo "+ grep -n maxCredentialURILength include/xrpl/protocol/Protocol.h"
grep -n "maxCredentialURILength" include/xrpl/protocol/Protocol.h
echo "+ grep -n ttCREDENTIAL_CREATE include/xrpl/protocol/detail/transactions.macro"
grep -n "ttCREDENTIAL_CREATE" include/xrpl/protocol/detail/transactions.macro
echo "+ grep -n ltCREDENTIAL include/xrpl/protocol/detail/ledger_entries.macro"
grep -n "ltCREDENTIAL" include/xrpl/protocol/detail/ledger_entries.macro
echo "+ grep -n CredentialCreate::preflight src/xrpld/app/tx/detail/Credentials.cpp"
grep -n "CredentialCreate::preflight" src/xrpld/app/tx/detail/Credentials.cpp
echo "+ grep -n CredentialAccept::preclaim src/xrpld/app/tx/detail/Credentials.cpp"
grep -n "CredentialAccept::preclaim" src/xrpld/app/tx/detail/Credentials.cpp
echo "+ grep -n CredentialDelete::doApply src/xrpld/app/tx/detail/Credentials.cpp"
grep -n "CredentialDelete::doApply" src/xrpld/app/tx/detail/Credentials.cpp
echo "+ grep -n checkExpired src/libxrpl/ledger/CredentialHelpers.cpp"
grep -n "checkExpired" src/libxrpl/ledger/CredentialHelpers.cpp
echo "+ grep -n validDomain src/libxrpl/ledger/CredentialHelpers.cpp"
grep -n "validDomain" src/libxrpl/ledger/CredentialHelpers.cpp
echo "+ grep -n deleteSLE src/libxrpl/ledger/CredentialHelpers.cpp"
grep -n "deleteSLE" src/libxrpl/ledger/CredentialHelpers.cpp
echo "+ grep -n tecBAD_CREDENTIALS include/xrpl/protocol/TER.h"
grep -n "tecBAD_CREDENTIALS" include/xrpl/protocol/TER.h
echo "UPSTREAM PIN CHECK PASS"
