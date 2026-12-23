#!/usr/bin/env python3
"""Offline postfiatd payment channel lifecycle model.

Pinned postfiatd 0085a1ff885d6a446369cf73a4430f75af22be55.
Tx types (include/xrpl/protocol/detail/transactions.macro):
ttPAYCHAN_CREATE 13 at :206-217, ttPAYCHAN_FUND 14 at :220-228,
ttPAYCHAN_CLAIM 15 at :231-242; all Delegation::delegatable,
uint256{} feature field, noPriv. Create requires sfDestination,
sfAmount, sfSettleDelay, sfPublicKey; sfCancelAfter and
sfDestinationTag optional. Fund requires sfChannel and sfAmount;
sfExpiration optional. Claim requires sfChannel; sfAmount,
sfBalance, sfSignature, sfPublicKey, sfCredentialIDs optional.
Entry ltPAYCHAN 0x0078 (ledger_entries.macro:369-385).
Keylet: include/xrpl/protocol/Indexes.h:238-240;
src/libxrpl/protocol/Indexes.cpp:79 namespace
XRP_PAYMENT_CHANNEL='x', :402-408 indexHash(namespace, src, dst,
seq). Features (features.macro): IncludeKeyletFields :38
Supported::yes VoteBehavior::DefaultNo; PayChanCancelAfter fix
:54 DefaultNo; Credentials :61 DefaultYes; DisallowIncoming :92
DefaultYes; PayChanRecipientOwnerDir fix :111 DefaultYes;
fix1543 :121 DefaultYes; DepositAuth :124 DefaultYes; PayChan
:151 XRPL_RETIRE. Generic preflight order:
src/xrpld/app/tx/detail/Transactor.h:410-435 (tx-type feature,
checkExtraFeatures, preflight1 flags, specific preflight,
preflight2, preflightSigValidated), temDISABLED first; base
preclaim returns tesSUCCESS at Transactor.h:232-238.
Transactor: src/xrpld/app/tx/detail/PayChan.cpp (618 lines;
closeChannel :116-168; create consequences/flags :172-183,
preflight :185-198, preclaim :200-256, doApply :258-328; fund
consequences/flags :332-343, preflight :345-352, doApply
:354-425, no preclaim override; claim checkExtraFeatures
:429-434, flags :436-441, preflight :443-495, preclaim
:497-509, doApply :511-616) and PayChan.h:27-107 (create/fund
ConsequencesFactory Custom, claim Normal).
after(now, mark) is strict now > mark
(include/xrpl/ledger/View.h:1193-1199;
src/libxrpl/ledger/View.cpp:3955-3959), but fund/claim expiry
tests use closeTime >= mark directly (PayChan.cpp:367-374,
525-532).
Public key type: src/libxrpl/protocol/PublicKey.cpp:223-237
(33 bytes; 0xED ed25519, 0x02/0x03 secp256k1, else none);
verify :289-318 (secp256k1 sha512Half + canonicality, ed25519
canonicality + 0xED prefix stripped). Claim authorization
message: include/xrpl/protocol/PayChan.h:30-39 (HashPrefix
paymentChannelClaim, channel key, amount drops as uint64);
prefix 'C','L','M' with zero low byte
(include/xrpl/protocol/HashPrefix.h:31-37,86-87).
Flags: include/xrpl/protocol/TxFlags.h:60-63 universal/mask,
:134-136 tfRenew 0x00010000, tfClose 0x00020000,
tfPayChanClaimMask. Account flags:
include/xrpl/protocol/LedgerFormats.h:126-127
lsfRequireDestTag 0x00020000, :130 lsfDisallowXRP 0x00080000,
:136 lsfDepositAuth 0x01000000, :144-145
lsfDisallowIncomingPayChan 0x10000000. sfSettleDelay is UINT32
(include/xrpl/protocol/detail/sfields.macro:107); sfChannel
UINT256 (:208); sfExpiration UINT32 (:76); sfCancelAfter
UINT32 (:104).
Deposit-auth: src/libxrpl/ledger/CredentialHelpers.cpp:360-394
verifyDepositPreauth; credential field checks :125-153
(empty, >8, or duplicate IDs temMALFORMED;
maxCredentialsArraySize=8 include/xrpl/protocol/Protocol.h:247);
credential validity :155-190 (missing, wrong subject, or
unaccepted tecBAD_CREDENTIALS).
Account-delete obligation: DeleteAccount.cpp:197-226
nonObligationDeleter (ltPAYCHAN absent, default nullptr),
:351-352 tecHAS_OBLIGATIONS. Invariant XRPNotCreated counts a
channel at sfAmount - sfBalance (InvariantCheck.cpp:176-232).
Codes: include/xrpl/protocol/TER.h (temMALFORMED=-299 :87,
sequence to temBAD_SIGNER=-272 :115; tefFAILURE=-199 :166,
tefBAD_LEDGER=-195 :170, tefINTERNAL=-192 :173; terRETRY=-99,
terNO_ACCOUNT=-96 :217; tesSUCCESS=0 :244; tec values explicit
:285-359).
Synthetic stdlib model only; it does not execute postfiatd code,
sign/apply a transaction, call RPC, or observe a ledger.
Accounts are labels; amounts/balances/reserves/times are plain
integers in abstract units; signature validity, credential
validity, directory success, account flags and amendment states
are inputs, not live-state claims. Keylet hashing, signature
cryptography and directory mechanics are documented-only; the
model reproduces branch order, comparisons and state deltas
stated in the source. Partial-mutation flags mark where the
source writes state before a later failure return; whether such
a failure commits is a transactor-framework question outside
this model.
"""

import hashlib
import json
import sys

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"

CONSTANTS = {
    "ttPAYCHAN_CREATE": 13,
    "ttPAYCHAN_FUND": 14,
    "ttPAYCHAN_CLAIM": 15,
    "ltPAYCHAN": 0x0078,
    "namespace_xrp_payment_channel": "x",
    "tfRenew": 0x00010000,
    "tfClose": 0x00020000,
    "lsfRequireDestTag": 0x00020000,
    "lsfDisallowXRP": 0x00080000,
    "lsfDepositAuth": 0x01000000,
    "lsfDisallowIncomingPayChan": 0x10000000,
    "public_key_len": 33,
    "max_credentials_array_size": 8,
    "claim_prefix": "CLM\\0",
}
EXPECTED_CONSTANTS_SHA256 = "d22da6c33298419daf7f55aaa0406e4c20c41fadb7611205c99c235685d00e54"

CODES = {
    "temMALFORMED": -299, "temBAD_AMOUNT": -298,
    "temBAD_EXPIRATION": -296, "temBAD_SIGNATURE": -282,
    "temDST_IS_SRC": -279, "temDISABLED": -273,
    "temBAD_SIGNER": -272, "tefBAD_LEDGER": -195,
    "tefINTERNAL": -192, "terNO_ACCOUNT": -96, "tesSUCCESS": 0,
    "tecUNFUNDED_PAYMENT": 104, "tecDIR_FULL": 121,
    "tecNO_DST": 124, "tecUNFUNDED": 129, "tecNO_TARGET": 138,
    "tecNO_PERMISSION": 139, "tecNO_ENTRY": 140,
    "tecINSUFFICIENT_RESERVE": 141, "tecDST_TAG_NEEDED": 143,
    "tecEXPIRED": 148, "tecHAS_OBLIGATIONS": 151,
    "tecBAD_CREDENTIALS": 193,
}

CASES = []


def case(name, expected, actual):
    CASES.append({"case": name, "expected": expected,
                  "actual": actual, "pass": expected == actual})


def public_key_type(key):
    # PublicKey.cpp:223-237. key is (length, first_byte).
    length, first = key
    if length == 33:
        if first == 0xED:
            return "ed25519"
        if first in (0x02, 0x03):
            return "secp256k1"
    return None


def generic_gate(tx_feature_on=True, extra_features_ok=True,
                 flags_ok=True, specific="tesSUCCESS"):
    # Transactor.h:410-435.
    if not tx_feature_on:
        return "temDISABLED"
    if not extra_features_ok:
        return "temDISABLED"
    if not flags_ok:
        return "temINVALID_FLAG"
    return specific


def flags_mask(kind, fix1543=True):
    # PayChan.cpp:178-183, 338-343, 436-441; TxFlags.h:60-63,134-136.
    if not fix1543:
        return "allow-any"
    if kind == "claim":
        return "tfPayChanClaimMask"
    return "tfUniversalMask"


def create_preflight(amount=100, native=True, account="src",
                     destination="dst", public_key=(33, 0x02),
                     settle_delay=3600, cancel_after=None):
    # PayChan.cpp:185-198. settle_delay/cancel_after are not read.
    del settle_delay, cancel_after
    if not native or amount <= 0:
        return "temBAD_AMOUNT"
    if account == destination:
        return "temDST_IS_SRC"
    if public_key_type(public_key) is None:
        return "temMALFORMED"
    return "tesSUCCESS"


def create_preclaim(account_exists=True, balance=1000, reserve=200,
                    amount=100, dst_exists=True,
                    disallow_incoming_feature=True,
                    disallow_incoming_paychan=False,
                    require_dest_tag=False, destination_tag=None,
                    deposit_auth_feature=True, disallow_xrp=False,
                    pseudo=False):
    # PayChan.cpp:200-256. reserve is accountReserve(ownerCount+1).
    if not account_exists:
        return "terNO_ACCOUNT"
    if balance < reserve:
        return "tecINSUFFICIENT_RESERVE"
    if balance < reserve + amount:
        return "tecUNFUNDED"
    if not dst_exists:
        return "tecNO_DST"
    if disallow_incoming_feature and disallow_incoming_paychan:
        return "tecNO_PERMISSION"
    if require_dest_tag and destination_tag is None:
        return "tecDST_TAG_NEEDED"
    if not deposit_auth_feature and disallow_xrp:
        return "tecNO_TARGET"
    if pseudo:
        return "tecNO_PERMISSION"
    return "tesSUCCESS"


def create_apply(now=1000, cancel_after=None,
                 fix_cancel_after=True, amount=100,
                 fix_keylet_fields=False, fix_recipient_dir=True,
                 owner_dir_ok=True, recipient_dir_ok=True):
    # PayChan.cpp:258-328. Returns (code, owner_delta,
    # entry_inserted, balance_deducted, sequence_field,
    # destination_node).
    if fix_cancel_after and cancel_after is not None \
            and now > cancel_after:  # after(): strict
        return ("tecEXPIRED", 0, False, False, False, False)
    inserted = True
    sequence_field = fix_keylet_fields
    if not owner_dir_ok:
        return ("tecDIR_FULL", 0, inserted, False,
                sequence_field, False)
    destination_node = False
    if fix_recipient_dir:
        if not recipient_dir_ok:
            return ("tecDIR_FULL", 0, inserted, False,
                    sequence_field, False)
        destination_node = True
    del amount
    return ("tesSUCCESS", 1, inserted, True,
            sequence_field, destination_node)


def close_channel(amount=100, balance=30, owner_dir_ok=True,
                  destination_node=True, fix_recipient_dir=True,
                  recipient_dir_ok=True, src_exists=True):
    # PayChan.cpp:116-168. Returns (code, refund, owner_delta,
    # erased, recipient_dir_removed).
    if not owner_dir_ok:
        return ("tefBAD_LEDGER", 0, 0, False, False)
    removed = False
    if destination_node and fix_recipient_dir:
        if not recipient_dir_ok:
            return ("tefBAD_LEDGER", 0, 0, False, False)
        removed = True
    if not src_exists:
        return ("tefINTERNAL", 0, 0, False, removed)
    return ("tesSUCCESS", amount - balance, -1, True, removed)


def fund_preflight(amount=50, native=True):
    # PayChan.cpp:345-352.
    if not native or amount <= 0:
        return "temBAD_AMOUNT"
    return "tesSUCCESS"


def fund_apply(exists=True, src="src", tx_account="src", now=1000,
               cancel_after=None, expiration=None, extend=None,
               settle_delay=100, balance=1000, reserve=200,
               amount=50, chan_amount=100, dst_exists=True):
    # PayChan.cpp:354-425. reserve is accountReserve(ownerCount).
    # Returns (code, chan_amount, expiration, extension_written,
    # owner_delta).
    if not exists:
        return ("tecNO_ENTRY", chan_amount, expiration, False, 0)
    if (cancel_after is not None and now >= cancel_after) or \
            (expiration is not None and now >= expiration):
        code = close_channel(amount=chan_amount, balance=0)[0]
        return (code, chan_amount, expiration, False, -1)
    if src != tx_account:
        return ("tecNO_PERMISSION", chan_amount, expiration,
                False, 0)
    written = False
    if extend is not None:
        min_expiration = now + settle_delay
        if expiration is not None and expiration < min_expiration:
            min_expiration = expiration
        if extend < min_expiration:
            return ("temBAD_EXPIRATION", chan_amount, expiration,
                    False, 0)
        expiration = extend
        written = True
    if balance < reserve:
        return ("tecINSUFFICIENT_RESERVE", chan_amount,
                expiration, written, 0)
    if balance < reserve + amount:
        return ("tecUNFUNDED", chan_amount, expiration,
                written, 0)
    if not dst_exists:
        return ("tecNO_DST", chan_amount, expiration, written, 0)
    return ("tesSUCCESS", chan_amount + amount, expiration,
            written, 0)


def claim_preflight(balance=None, balance_native=True, amount=None,
                    amount_native=True, close=False, renew=False,
                    signature=False, public_key=(33, 0x02),
                    signature_valid=True, credential_ids=None):
    # PayChan.cpp:443-495. public_key=None means field absent.
    if balance is not None and (not balance_native or balance <= 0):
        return "temBAD_AMOUNT"
    if amount is not None and (not amount_native or amount <= 0):
        return "temBAD_AMOUNT"
    if balance is not None and amount is not None \
            and balance > amount:
        return "temBAD_AMOUNT"
    if close and renew:
        return "temMALFORMED"
    if signature:
        if public_key is None or balance is None:
            return "temMALFORMED"
        auth_amount = amount if amount is not None else balance
        if balance > auth_amount:
            return "temBAD_AMOUNT"
        if public_key_type(public_key) is None:
            return "temMALFORMED"
        if not signature_valid:
            return "temBAD_SIGNATURE"
    if credential_ids is not None:
        if len(credential_ids) == 0 or len(credential_ids) > 8 \
                or len(set(credential_ids)) != len(credential_ids):
            return "temMALFORMED"
    return "tesSUCCESS"


def claim_preclaim(credentials_feature=True, credential_ids=None,
                   credentials_valid=True):
    # PayChan.cpp:497-509; CredentialHelpers.cpp:155-190.
    if not credentials_feature:
        return "tesSUCCESS"  # base preclaim, Transactor.h:232-238
    if credential_ids is not None and not credentials_valid:
        return "tecBAD_CREDENTIALS"
    return "tesSUCCESS"


def verify_deposit_preauth(tx_account, dst, deposit_auth_flag=False,
                           preauthorized=False,
                           credential_ids=None,
                           credential_authorized=False,
                           expired_credential=False):
    # CredentialHelpers.cpp:360-394.
    if credential_ids is not None and expired_credential:
        return "tecEXPIRED"
    if deposit_auth_flag and tx_account != dst:
        if not preauthorized:
            if credential_ids is None:
                return "tecNO_PERMISSION"
            if not credential_authorized:
                return "tecNO_PERMISSION"
    return "tesSUCCESS"


def claim_apply(exists=True, src="src", dst="dst",
                tx_account="dst", now=1000, cancel_after=None,
                expiration=None, req_balance=None, chan_balance=30,
                chan_funds=100, signature=True,
                signer_matches=True, dst_exists=True,
                deposit_auth_feature=True, disallow_xrp=False,
                deposit_auth_flag=False, preauthorized=False,
                credential_ids=None, credential_authorized=False,
                expired_credential=False, renew=False, close=False,
                settle_delay=100):
    # PayChan.cpp:511-616. Returns (code, chan_balance, paid_delta,
    # expiration, closed).
    if not exists:
        return ("tecNO_TARGET", chan_balance, 0, expiration, False)
    if (cancel_after is not None and now >= cancel_after) or \
            (expiration is not None and now >= expiration):
        code = close_channel(amount=chan_funds,
                             balance=chan_balance)[0]
        return (code, chan_balance, 0, expiration, True)
    if tx_account != src and tx_account != dst:
        return ("tecNO_PERMISSION", chan_balance, 0, expiration,
                False)
    paid = 0
    if req_balance is not None:
        if tx_account == dst and not signature:
            return ("temBAD_SIGNATURE", chan_balance, 0,
                    expiration, False)
        if signature and not signer_matches:
            return ("temBAD_SIGNER", chan_balance, 0, expiration,
                    False)
        if req_balance > chan_funds:
            return ("tecUNFUNDED_PAYMENT", chan_balance, 0,
                    expiration, False)
        if req_balance <= chan_balance:
            return ("tecUNFUNDED_PAYMENT", chan_balance, 0,
                    expiration, False)
        if not dst_exists:
            return ("tecNO_DST", chan_balance, 0, expiration,
                    False)
        if not deposit_auth_feature and tx_account == src \
                and disallow_xrp:
            return ("tecNO_TARGET", chan_balance, 0, expiration,
                    False)
        if deposit_auth_feature:
            err = verify_deposit_preauth(
                tx_account, dst, deposit_auth_flag, preauthorized,
                credential_ids, credential_authorized,
                expired_credential)
            if err != "tesSUCCESS":
                return (err, chan_balance, 0, expiration, False)
        paid = req_balance - chan_balance
        chan_balance = req_balance
    if renew:
        if src != tx_account:
            return ("tecNO_PERMISSION", chan_balance, paid,
                    expiration, False)
        expiration = None
    if close:
        if dst == tx_account or chan_balance == chan_funds:
            code = close_channel(amount=chan_funds,
                                 balance=chan_balance)[0]
            return (code, chan_balance, paid, expiration, True)
        settle_expiration = now + settle_delay
        if expiration is None or expiration > settle_expiration:
            expiration = settle_expiration
    return ("tesSUCCESS", chan_balance, paid, expiration, False)


NON_OBLIGATION = {"ltOFFER", "ltSIGNER_LIST", "ltTICKET",
                  "ltDEPOSIT_PREAUTH", "ltNFTOKEN_OFFER", "ltDID",
                  "ltORACLE", "ltCREDENTIAL", "ltDELEGATE"}


def main():
    case("constants_and_types",
         [13, 14, 15, 0x0078, "x", 0x00010000, 0x00020000, 33, 8],
         [CONSTANTS["ttPAYCHAN_CREATE"],
          CONSTANTS["ttPAYCHAN_FUND"],
          CONSTANTS["ttPAYCHAN_CLAIM"], CONSTANTS["ltPAYCHAN"],
          CONSTANTS["namespace_xrp_payment_channel"],
          CONSTANTS["tfRenew"], CONSTANTS["tfClose"],
          CONSTANTS["public_key_len"],
          CONSTANTS["max_credentials_array_size"]])
    case("keylet_namespace_and_inputs",
         [True, True, True, True],
         [CONSTANTS["namespace_xrp_payment_channel"] == "x",
          ("src", "dst", 7) != ("src", "dst", 8),
          ("src", "dst", 7) != ("src", "other", 7),
          ("src", "dst", 7) != ("other", "dst", 7)])
    case("generic_gate_order_claim_credentials",
         ["temDISABLED", "temDISABLED", "temINVALID_FLAG",
          "tesSUCCESS"],
         [generic_gate(tx_feature_on=False),
          generic_gate(extra_features_ok=False),
          generic_gate(flags_ok=False),
          generic_gate()])
    case("flags_masks_fix1543",
         ["tfUniversalMask", "tfUniversalMask",
          "tfPayChanClaimMask", "allow-any", "allow-any"],
         [flags_mask("create"), flags_mask("fund"),
          flags_mask("claim"), flags_mask("create", False),
          flags_mask("claim", False)])
    case("public_key_type_bounds",
         ["ed25519", "secp256k1", "secp256k1", None, None, None],
         [public_key_type((33, 0xED)),
          public_key_type((33, 0x02)),
          public_key_type((33, 0x03)),
          public_key_type((33, 0x04)),
          public_key_type((32, 0xED)),
          public_key_type((34, 0x02))])
    case("create_preflight_amount_dst_pubkey_order",
         ["temBAD_AMOUNT", "temBAD_AMOUNT", "temBAD_AMOUNT",
          "temDST_IS_SRC", "temMALFORMED", "tesSUCCESS",
          "tesSUCCESS"],
         [create_preflight(amount=0),
          create_preflight(amount=-1),
          create_preflight(native=False),
          create_preflight(destination="src"),
          create_preflight(public_key=(33, 0x04)),
          create_preflight(public_key=(33, 0xED)),
          create_preflight()])
    case("create_preflight_settle_delay_unvalidated",
         ["tesSUCCESS", "tesSUCCESS", "tesSUCCESS"],
         [create_preflight(settle_delay=0),
          create_preflight(settle_delay=0xFFFFFFFF),
          create_preflight(cancel_after=1)])
    case("create_preclaim_reserve_equality",
         ["terNO_ACCOUNT", "tecINSUFFICIENT_RESERVE",
          "tecUNFUNDED", "tecUNFUNDED", "tesSUCCESS"],
         [create_preclaim(account_exists=False),
          create_preclaim(balance=199),
          create_preclaim(balance=200),
          create_preclaim(balance=299),
          create_preclaim(balance=300)])
    case("create_preclaim_reserve_before_dst",
         ["tecINSUFFICIENT_RESERVE", "tecUNFUNDED", "tecNO_DST"],
         [create_preclaim(balance=0, dst_exists=False),
          create_preclaim(balance=250, dst_exists=False),
          create_preclaim(dst_exists=False)])
    case("create_preclaim_dst_checks_order",
         ["tecNO_PERMISSION", "tesSUCCESS",
          "tecDST_TAG_NEEDED", "tesSUCCESS", "tecNO_TARGET",
          "tesSUCCESS", "tecNO_PERMISSION", "tecNO_PERMISSION"],
         [create_preclaim(disallow_incoming_paychan=True),
          create_preclaim(disallow_incoming_feature=False,
                          disallow_incoming_paychan=True),
          create_preclaim(require_dest_tag=True),
          create_preclaim(require_dest_tag=True,
                          destination_tag=7),
          create_preclaim(deposit_auth_feature=False,
                          disallow_xrp=True),
          create_preclaim(deposit_auth_feature=True,
                          disallow_xrp=True),
          create_preclaim(pseudo=True),
          create_preclaim(pseudo=True, disallow_xrp=True)])
    case("create_apply_cancelafter_fix_gate",
         ["tecEXPIRED", "tesSUCCESS", "tesSUCCESS",
          "tesSUCCESS"],
         [create_apply(now=1001, cancel_after=1000)[0],
          create_apply(now=1000, cancel_after=1000)[0],
          create_apply(now=999, cancel_after=1000)[0],
          create_apply(now=1001, cancel_after=1000,
                       fix_cancel_after=False)[0]])
    case("create_apply_success_nodes_fields",
         [["tesSUCCESS", 1, True, True, False, True],
          ["tesSUCCESS", 1, True, True, True, False]],
         [list(create_apply()),
          list(create_apply(fix_keylet_fields=True,
                            fix_recipient_dir=False))])
    case("create_apply_dir_full_partial",
         [["tecDIR_FULL", 0, True, False, False, False],
          ["tecDIR_FULL", 0, True, False, False, False]],
         [list(create_apply(owner_dir_ok=False)),
          list(create_apply(recipient_dir_ok=False))])
    case("fund_preflight_amount",
         ["temBAD_AMOUNT", "temBAD_AMOUNT", "temBAD_AMOUNT",
          "tesSUCCESS"],
         [fund_preflight(amount=0), fund_preflight(amount=-5),
          fund_preflight(native=False), fund_preflight()])
    case("fund_missing_and_expired_close_anyone",
         [["tecNO_ENTRY", 100, None, False, 0],
          ["tesSUCCESS", 100, 1000, False, -1],
          ["tesSUCCESS", 100, None, False, -1],
          ["tesSUCCESS", 150, 1001, False, 0]],
         [list(fund_apply(exists=False)),
          list(fund_apply(tx_account="third", now=1000,
                          expiration=1000)),
          list(fund_apply(tx_account="third", now=1000,
                          cancel_after=1000)),
          list(fund_apply(now=1000, expiration=1001))])
    case("fund_owner_only_after_expiry_check",
         ["tecNO_PERMISSION", "tecNO_PERMISSION", "tesSUCCESS"],
         [fund_apply(tx_account="dst")[0],
          fund_apply(tx_account="third")[0],
          fund_apply(tx_account="src")[0]])
    case("fund_expiration_extension_min",
         ["temBAD_EXPIRATION", "tesSUCCESS", "tesSUCCESS"],
         [fund_apply(now=1000, settle_delay=100,
                     extend=1099)[0],
          fund_apply(now=1000, settle_delay=100,
                     extend=1100)[0],
          fund_apply(now=1000, settle_delay=100,
                     extend=5000)[0]])
    case("fund_expiration_grandfather_existing",
         [["temBAD_EXPIRATION", 100, 1050, False, 0],
          ["tesSUCCESS", 150, 1050, True, 0],
          ["tesSUCCESS", 150, 1099, True, 0]],
         [list(fund_apply(now=1000, expiration=1050,
                          settle_delay=100, extend=1049)),
          list(fund_apply(now=1000, expiration=1050,
                          settle_delay=100, extend=1050)),
          list(fund_apply(now=1000, expiration=1050,
                          settle_delay=100, extend=1099))])
    case("fund_extension_partial_before_reserve",
         [["tecINSUFFICIENT_RESERVE", 100, 2000, True, 0],
          ["tecNO_DST", 100, 2000, True, 0],
          ["temBAD_EXPIRATION", 100, None, False, 0]],
         [list(fund_apply(now=1000, extend=2000, balance=0)),
          list(fund_apply(now=1000, extend=2000,
                          dst_exists=False)),
          list(fund_apply(now=1000, extend=1000, balance=0))])
    case("fund_reserve_owner_count_not_plus_one",
         ["tecINSUFFICIENT_RESERVE", "tecUNFUNDED",
          "tecUNFUNDED", "tesSUCCESS"],
         [fund_apply(balance=199)[0], fund_apply(balance=200)[0],
          fund_apply(balance=249)[0], fund_apply(balance=250)[0]])
    case("fund_dst_missing_after_reserve_no_depositauth",
         ["tecINSUFFICIENT_RESERVE", "tecNO_DST", "tesSUCCESS"],
         [fund_apply(balance=0, dst_exists=False)[0],
          fund_apply(dst_exists=False)[0],
          fund_apply()[0]])
    case("fund_success_amount_owner_unchanged",
         [["tesSUCCESS", 150, None, False, 0],
          ["tesSUCCESS", 101, 2000, True, 0]],
         [list(fund_apply()),
          list(fund_apply(amount=1, extend=2000))])
    case("claim_preflight_amounts_order",
         ["temBAD_AMOUNT", "temBAD_AMOUNT", "temBAD_AMOUNT",
          "temBAD_AMOUNT", "temBAD_AMOUNT", "tesSUCCESS",
          "tesSUCCESS"],
         [claim_preflight(balance=0),
          claim_preflight(balance=-1),
          claim_preflight(balance_native=False, balance=10),
          claim_preflight(amount=0),
          claim_preflight(balance=60, amount=50),
          claim_preflight(balance=50, amount=50),
          claim_preflight()])
    case("claim_preflight_close_renew_malformed",
         ["temMALFORMED", "tesSUCCESS", "tesSUCCESS"],
         [claim_preflight(close=True, renew=True),
          claim_preflight(close=True),
          claim_preflight(renew=True)])
    case("claim_preflight_signature_requirements",
         ["temMALFORMED", "temMALFORMED", "tesSUCCESS"],
         [claim_preflight(signature=True, balance=50,
                          public_key=None),
          claim_preflight(signature=True, balance=None),
          claim_preflight(signature=True, balance=50)])
    case("claim_preflight_signature_verify_and_auth_amount",
         ["tesSUCCESS", "temBAD_SIGNATURE", "temMALFORMED",
          "temBAD_AMOUNT"],
         [claim_preflight(signature=True, balance=50,
                          amount=80),
          claim_preflight(signature=True, balance=50,
                          signature_valid=False),
          claim_preflight(signature=True, balance=50,
                          public_key=(33, 0x04),
                          signature_valid=False),
          claim_preflight(signature=True, balance=90,
                          amount=80)])
    case("claim_preflight_credentials_fields_last",
         ["temMALFORMED", "temMALFORMED", "temMALFORMED",
          "tesSUCCESS", "temBAD_SIGNATURE"],
         [claim_preflight(credential_ids=[]),
          claim_preflight(credential_ids=list(range(9))),
          claim_preflight(credential_ids=[1, 1]),
          claim_preflight(credential_ids=list(range(8))),
          claim_preflight(signature=True, balance=50,
                          signature_valid=False,
                          credential_ids=[])] )
    case("claim_preclaim_credentials_gate",
         ["tesSUCCESS", "tecBAD_CREDENTIALS", "tesSUCCESS",
          "tesSUCCESS"],
         [claim_preclaim(credentials_feature=False,
                         credential_ids=[1],
                         credentials_valid=False),
          claim_preclaim(credential_ids=[1],
                         credentials_valid=False),
          claim_preclaim(credential_ids=[1]),
          claim_preclaim()])
    case("claim_apply_missing_and_third_party",
         [["tecNO_TARGET", 30, 0, None, False],
          ["tecNO_PERMISSION", 30, 0, None, False],
          ["tesSUCCESS", 30, 0, None, False]],
         [list(claim_apply(exists=False)),
          list(claim_apply(tx_account="third")),
          list(claim_apply(tx_account="src", signature=False))])
    case("claim_apply_expired_close_anyone_equality",
         [["tesSUCCESS", 30, 0, 1000, True],
          ["tesSUCCESS", 30, 0, None, True],
          ["tecNO_PERMISSION", 30, 0, 1001, False]],
         [list(claim_apply(tx_account="third", now=1000,
                           expiration=1000)),
          list(claim_apply(tx_account="third", now=1000,
                           cancel_after=999)),
          list(claim_apply(tx_account="third", now=1000,
                           expiration=1001))])
    case("claim_apply_dst_needs_signature_src_does_not",
         [["temBAD_SIGNATURE", 30, 0, None, False],
          ["tesSUCCESS", 50, 20, None, False],
          ["tesSUCCESS", 50, 20, None, False]],
         [list(claim_apply(req_balance=50, signature=False)),
          list(claim_apply(tx_account="src", req_balance=50,
                           signature=False)),
          list(claim_apply(req_balance=50, signature=True))])
    case("claim_apply_wrong_signer_key",
         [["temBAD_SIGNER", 30, 0, None, False],
          ["tesSUCCESS", 50, 20, None, False]],
         [list(claim_apply(req_balance=50,
                           signer_matches=False)),
          list(claim_apply(tx_account="src", req_balance=50,
                           signature=False,
                           signer_matches=False))])
    case("claim_apply_balance_bounds_monotonic",
         [["tecUNFUNDED_PAYMENT", 30, 0, None, False],
          ["tecUNFUNDED_PAYMENT", 30, 0, None, False],
          ["tecUNFUNDED_PAYMENT", 30, 0, None, False],
          ["tesSUCCESS", 100, 70, None, False]],
         [list(claim_apply(req_balance=101)),
          list(claim_apply(req_balance=30)),
          list(claim_apply(req_balance=29)),
          list(claim_apply(req_balance=100))])
    case("claim_apply_dst_missing_and_disallowxrp",
         [["tecNO_DST", 30, 0, None, False],
          ["tecNO_TARGET", 30, 0, None, False],
          ["tesSUCCESS", 50, 20, None, False],
          ["tesSUCCESS", 50, 20, None, False]],
         [list(claim_apply(req_balance=50, dst_exists=False)),
          list(claim_apply(tx_account="src", req_balance=50,
                           signature=False,
                           deposit_auth_feature=False,
                           disallow_xrp=True)),
          list(claim_apply(req_balance=50,
                           deposit_auth_feature=False,
                           disallow_xrp=True)),
          list(claim_apply(tx_account="src", req_balance=50,
                           signature=False,
                           deposit_auth_feature=True,
                           disallow_xrp=True))])
    case("claim_apply_deposit_auth",
         [["tecNO_PERMISSION", 30, 0, None, False],
          ["tesSUCCESS", 50, 20, None, False],
          ["tesSUCCESS", 50, 20, None, False],
          ["tesSUCCESS", 50, 20, None, False],
          ["tecEXPIRED", 30, 0, None, False]],
         [list(claim_apply(tx_account="src", req_balance=50,
                           signature=False,
                           deposit_auth_flag=True)),
          list(claim_apply(tx_account="src", req_balance=50,
                           signature=False,
                           deposit_auth_flag=True,
                           preauthorized=True)),
          list(claim_apply(req_balance=50,
                           deposit_auth_flag=True)),
          list(claim_apply(tx_account="src", req_balance=50,
                           signature=False,
                           deposit_auth_flag=True,
                           credential_ids=[1],
                           credential_authorized=True)),
          list(claim_apply(tx_account="src", req_balance=50,
                           signature=False,
                           deposit_auth_flag=True,
                           credential_ids=[1],
                           expired_credential=True))])
    case("claim_apply_delta_payment",
         [["tesSUCCESS", 31, 1, None, False],
          ["tesSUCCESS", 99, 69, None, False]],
         [list(claim_apply(req_balance=31)),
          list(claim_apply(req_balance=99))])
    case("claim_renew_src_only_clears_expiration_not_cancelafter",
         [["tesSUCCESS", 30, 0, None, False],
          ["tecNO_PERMISSION", 30, 0, 5000, False],
          ["tecNO_PERMISSION", 50, 20, 5000, False]],
         [list(claim_apply(tx_account="src", signature=False,
                           renew=True, expiration=5000,
                           cancel_after=9000)),
          list(claim_apply(renew=True, expiration=5000)),
          list(claim_apply(req_balance=50, renew=True,
                           expiration=5000))])
    case("claim_close_dst_or_dry_immediate",
         [["tesSUCCESS", 30, 0, None, True],
          ["tesSUCCESS", 100, 0, None, True],
          ["tesSUCCESS", 100, 70, None, True]],
         [list(claim_apply(close=True)),
          list(claim_apply(tx_account="src", signature=False,
                           close=True, chan_balance=100)),
          list(claim_apply(req_balance=100, close=True))])
    case("claim_close_src_settle_delay_expiration",
         [["tesSUCCESS", 30, 0, 1100, False],
          ["tesSUCCESS", 30, 0, 1050, False],
          ["tesSUCCESS", 30, 0, 1100, False],
          ["tesSUCCESS", 30, 0, 1000, False]],
         [list(claim_apply(tx_account="src", signature=False,
                           close=True, now=1000,
                           settle_delay=100)),
          list(claim_apply(tx_account="src", signature=False,
                           close=True, now=1000, settle_delay=100,
                           expiration=1050)),
          list(claim_apply(tx_account="src", signature=False,
                           close=True, now=1000, settle_delay=100,
                           expiration=5000)),
          list(claim_apply(tx_account="src", signature=False,
                           close=True, now=1000, settle_delay=0))])
    case("close_channel_refund_owner_dir",
         [["tesSUCCESS", 70, -1, True, True],
          ["tesSUCCESS", 0, -1, True, True],
          ["tefBAD_LEDGER", 0, 0, False, False],
          ["tefBAD_LEDGER", 0, 0, False, False],
          ["tesSUCCESS", 70, -1, True, False],
          ["tefINTERNAL", 0, 0, False, True]],
         [list(close_channel()),
          list(close_channel(amount=100, balance=100)),
          list(close_channel(owner_dir_ok=False)),
          list(close_channel(recipient_dir_ok=False)),
          list(close_channel(fix_recipient_dir=False)),
          list(close_channel(src_exists=False))])
    case("account_delete_obligation",
         ["tecHAS_OBLIGATIONS", "deletable",
          "tecHAS_OBLIGATIONS"],
         ["tecHAS_OBLIGATIONS" if "ltPAYCHAN" not in NON_OBLIGATION
          else "deletable",
          "deletable" if "ltDEPOSIT_PREAUTH" in NON_OBLIGATION
          else "tecHAS_OBLIGATIONS",
          "tecHAS_OBLIGATIONS" if "ltESCROW" not in NON_OBLIGATION
          else "deletable"])
    case("invariant_xrp_not_created_paychan",
         [70, 0, 100, -10],
         [100 - 30, 100 - 100, 100 - 0, 90 - 100])
    case("lifecycle_create_claim_close",
         [["tesSUCCESS", 1], ["tesSUCCESS", 40, 40, None, False],
          ["tesSUCCESS", 40, 0, 1100, False],
          ["tesSUCCESS", 40, 0, 1100, True]],
         [list(create_apply()[:2]),
          list(claim_apply(req_balance=40, chan_balance=0)),
          list(claim_apply(tx_account="src", signature=False,
                           close=True, now=1000, settle_delay=100,
                           chan_balance=40)),
          list(fund_apply(tx_account="third", now=1100,
                          expiration=1100, chan_amount=100))[:1]
          + [40, 0, 1100, True]])
    case("lifecycle_create_fund_expire_close",
         [["tesSUCCESS", 150, None, False, 0],
          ["tesSUCCESS", 150, 2000, True, 0],
          ["tesSUCCESS", 150, 2000, False, -1]],
         [list(fund_apply()),
          list(fund_apply(amount=1, extend=2000,
                          chan_amount=149)),
          list(fund_apply(tx_account="dst", now=2000,
                          expiration=2000, chan_amount=150))])
    case("exact_result_codes",
         [-299, -298, -296, -282, -279, -273, -272, -195, -192,
          -96, 0, 104, 121, 124, 129, 138, 139, 140, 141, 143,
          148, 151, 193],
         [CODES[k] for k in
          ["temMALFORMED", "temBAD_AMOUNT", "temBAD_EXPIRATION",
           "temBAD_SIGNATURE", "temDST_IS_SRC", "temDISABLED",
           "temBAD_SIGNER", "tefBAD_LEDGER", "tefINTERNAL",
           "terNO_ACCOUNT", "tesSUCCESS", "tecUNFUNDED_PAYMENT",
           "tecDIR_FULL", "tecNO_DST", "tecUNFUNDED",
           "tecNO_TARGET", "tecNO_PERMISSION", "tecNO_ENTRY",
           "tecINSUFFICIENT_RESERVE", "tecDST_TAG_NEEDED",
           "tecEXPIRED", "tecHAS_OBLIGATIONS",
           "tecBAD_CREDENTIALS"]])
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
