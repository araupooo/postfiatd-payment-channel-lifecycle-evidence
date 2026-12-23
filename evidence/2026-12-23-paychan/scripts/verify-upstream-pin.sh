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
echo "+ grep -n ttPAYCHAN_CREATE include/xrpl/protocol/detail/transactions.macro"
grep -n "ttPAYCHAN_CREATE" include/xrpl/protocol/detail/transactions.macro
echo "+ grep -n ttPAYCHAN_FUND include/xrpl/protocol/detail/transactions.macro"
grep -n "ttPAYCHAN_FUND" include/xrpl/protocol/detail/transactions.macro
echo "+ grep -n ttPAYCHAN_CLAIM include/xrpl/protocol/detail/transactions.macro"
grep -n "ttPAYCHAN_CLAIM" include/xrpl/protocol/detail/transactions.macro
echo "+ grep -n ltPAYCHAN include/xrpl/protocol/detail/ledger_entries.macro"
grep -n "ltPAYCHAN" include/xrpl/protocol/detail/ledger_entries.macro
echo "+ grep -n PayChanCreate::preflight src/xrpld/app/tx/detail/PayChan.cpp"
grep -n "PayChanCreate::preflight" src/xrpld/app/tx/detail/PayChan.cpp
echo "+ grep -n PayChanFund::doApply src/xrpld/app/tx/detail/PayChan.cpp"
grep -n "PayChanFund::doApply" src/xrpld/app/tx/detail/PayChan.cpp
echo "+ grep -n PayChanClaim::doApply src/xrpld/app/tx/detail/PayChan.cpp"
grep -n "PayChanClaim::doApply" src/xrpld/app/tx/detail/PayChan.cpp
echo "+ grep -n serializePayChanAuthorization include/xrpl/protocol/PayChan.h"
grep -n "serializePayChanAuthorization" include/xrpl/protocol/PayChan.h
echo "+ grep -n fixPayChanCancelAfter src/xrpld/app/tx/detail/PayChan.cpp"
grep -n "fixPayChanCancelAfter" src/xrpld/app/tx/detail/PayChan.cpp
echo "+ grep -n tecUNFUNDED_PAYMENT include/xrpl/protocol/TER.h"
grep -n "tecUNFUNDED_PAYMENT" include/xrpl/protocol/TER.h
echo "UPSTREAM PIN CHECK PASS"
