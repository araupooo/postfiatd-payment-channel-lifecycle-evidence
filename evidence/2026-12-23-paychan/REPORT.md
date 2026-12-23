# Postfiatd payment channel lifecycle: source-traced evidence

Pinned upstream: postfiatorg/postfiatd
`0085a1ff885d6a446369cf73a4430f75af22be55`. All file:line
citations below were verified by grep/direct reads on a local
checkout of that commit. Labels: [FAKTA] verified in source,
[ESTIMASI] modelled/reported number, [ANALISIS] interpretation.
Harness: `harness/model.py`, 46 cases, synthetic stdlib model;
it does not execute postfiatd code or observe any ledger.
Transactor paths below are `src/xrpld/app/tx/detail/` and macro
paths `include/xrpl/protocol/detail/` unless given in full.
PayChan.cpp is 618 lines; PayChan.h declares the three classes
at PayChan.h:27-107.

## S1. Types, entry, keylet, gates

[FAKTA] ttPAYCHAN_CREATE 13 (transactions.macro:206-217),
ttPAYCHAN_FUND 14 (:220-228), ttPAYCHAN_CLAIM 15 (:231-242);
all Delegation::delegatable, noPriv, and the feature field is
`uint256{}` in all three, unlike feature-gated types that name
an amendment there [ANALISIS: no tx-type feature gate; gating
is inside the transactors, S2-S6]. Create requires
sfDestination, sfAmount, sfSettleDelay and sfPublicKey;
sfCancelAfter and sfDestinationTag are optional. Fund requires
sfChannel and sfAmount; sfExpiration is optional. Claim
requires sfChannel; sfAmount, sfBalance, sfSignature,
sfPublicKey and sfCredentialIDs are optional, so a claim can
carry no balance at all (a pure close/renew request, S6).
[FAKTA] ltPAYCHAN 0x0078 entry (ledger_entries.macro:369-385):
sfAccount, sfDestination, sfAmount, sfBalance, sfPublicKey,
sfSettleDelay, sfOwnerNode, sfPreviousTxnID,
sfPreviousTxnLgrSeq soeREQUIRED; sfSequence, sfExpiration,
sfCancelAfter, sfSourceTag, sfDestinationTag,
sfDestinationNode soeOPTIONAL; no soeDEFAULT field. A channel
is XRP-only in shape: sfAmount/sfBalance hold the deposited
total and the already-paid total, and every amount test below
requires a native amount.
[FAKTA] Keylet: keylet::payChan(src, dst, seq) =
{ltPAYCHAN, indexHash(LedgerNameSpace::XRP_PAYMENT_CHANNEL,
src, dst, seq)} (include/xrpl/protocol/Indexes.h:238-240;
src/libxrpl/protocol/Indexes.cpp:402-408), namespace byte
XRP_PAYMENT_CHANNEL = 'x' (Indexes.cpp:79). Unlike an escrow
keylet, the derivation inputs include the destination as well
as the creator and a 32-bit sequence value [ANALISIS]. Create
uses ctx_.tx.getSeqValue() (sequence or ticket value,
PayChan.cpp:276-280 comment and code); fund/claim do not
derive the keylet at all, they take the raw sfChannel uint256
as the entry key (PayChan.cpp:357, 514), so the caller must
name the channel ID exactly and no src/dst/seq cross-check
exists on those paths [ANALISIS].
[FAKTA] Features (features.macro): IncludeKeyletFields fix
:38 and PayChanCancelAfter fix :54, Supported::yes,
VoteBehavior::DefaultNo; Credentials :61, DisallowIncoming
:92, PayChanRecipientOwnerDir fix :111, fix1543 :121 and
DepositAuth :124, Supported::yes, VoteBehavior::DefaultYes.
PayChan :151 is XRPL_RETIRE. [ANALISIS] Supported/vote values
are source defaults only; activation on any live network is
not claimed here, and every gated branch below is reported for
both states where the code keeps both. The DefaultNo default
on PayChanCancelAfter matters: the create-time CancelAfter
check in S4 is off unless that fix is enabled.
[FAKTA] Generic preflight order: tx-type feature,
checkExtraFeatures, preflight1 (flags), specific preflight,
preflight2, preflightSigValidated (Transactor.h:410-435),
temDISABLED first. Only PayChanClaim overrides
checkExtraFeatures (PayChan.cpp:429-434): sfCredentialIDs
present requires featureCredentials. Create/fund override
getFlagsMask identically (PayChan.cpp:178-183, 338-343):
fix1543 on means tfUniversalMask only; fix1543 off returns 0,
commented "Allow any flags". Claim's mask is
tfPayChanClaimMask under fix1543 (PayChan.cpp:436-441), which
additionally allows tfRenew 0x00010000 and tfClose 0x00020000
(include/xrpl/protocol/TxFlags.h:60-63,134-136). Create and
fund have ConsequencesFactory Custom (PayChan.h:30,59) with
makeTxConsequences returning the sfAmount XRP value
(PayChan.cpp:172-176, 332-336); claim is Normal
(PayChan.h:85). PayChanFund has no preclaim override at all
(PayChan.h:56-78), so every fund state check lives in doApply
(S5); the base preclaim returns tesSUCCESS
(Transactor.h:232-238).
[FAKTA] after(now, mark) is strict: now.time_since_epoch()
count > mark (include/xrpl/ledger/View.h:1193-1199;
src/libxrpl/ledger/View.cpp:3955-3959). Create uses after()
for CancelAfter (S4), but fund and claim expiry tests compare
closeTime >= mark directly (PayChan.cpp:367-374, 525-532), so
equality closes a channel on touch while equality still
creates one [ANALISIS: the two conventions coexist in one
file; harness cases create_apply_cancelafter_fix_gate,
fund_missing_and_expired_close_anyone,
claim_apply_expired_close_anyone_equality].
[FAKTA] sfSettleDelay, sfExpiration and sfCancelAfter are
UINT32 fields and sfChannel is UINT256
(include/xrpl/protocol/detail/sfields.macro:76,104,107,208).
No transactor below validates a minimum or maximum settle
delay; 0 and 0xFFFFFFFF both pass create preflight
[ANALISIS from PayChan.cpp:185-198 reading neither field].

## S2. PayChanCreate preflight (PayChan.cpp:185-198)

Branch order is amount, then destination-is-source, then
public key; the first failure wins, and nothing else is read.
[FAKTA] A non-XRP amount (isXRP is amount.native(),
include/xrpl/protocol/STAmount.h:795-799) or amount <= 0 is
temBAD_AMOUNT (:188-189). Zero, negative and issued-currency
amounts are all rejected with the same code; there is no
token payment channel path in this transactor.
[FAKTA] sfAccount == sfDestination is temDST_IS_SRC
(:191-192), checked only after the amount, so a self-channel
with a zero amount returns temBAD_AMOUNT, not temDST_IS_SRC
[ANALISIS from branch order].
[FAKTA] The sfPublicKey must have a recognised type, else
temMALFORMED (:194-195). publicKeyType accepts exactly 33
bytes with first byte 0xED (ed25519) or 0x02/0x03 (secp256k1)
and nothing else (src/libxrpl/protocol/PublicKey.cpp:223-237);
it is a shape test only, it does not check that a secp256k1
point is on the curve [ANALISIS: curve validity is first
tested when a claim signature is verified, S6].
[FAKTA] sfSettleDelay and sfCancelAfter are not read in
preflight at all: a settle delay of 0, a settle delay of
0xFFFFFFFF, and a CancelAfter in the past all pass preflight
(PayChan.cpp:185-198). Any CancelAfter rejection happens
later, in doApply, and only under fixPayChanCancelAfter (S4).

## S3. PayChanCreate preclaim (PayChan.cpp:200-256)

Branch order is source existence, reserve/funds, then the
destination block; reserve failures mask every destination
problem [ANALISIS from order].
[FAKTA] A missing source account is terNO_ACCOUNT (:203-206).
Reserve is accountReserve(ownerCount + 1) — the +1 prices the
channel object about to be created (:210-212). Balance below
reserve is tecINSUFFICIENT_RESERVE (:214-215); balance below
reserve + amount is tecUNFUNDED (:217-218). Both comparisons
are strict `<`, so balance exactly equal to reserve passes
the first test and balance exactly equal to reserve + amount
passes both (harness case
create_preclaim_reserve_equality).
[FAKTA] Destination block (:221-253), in order: missing
destination account tecNO_DST (:225-227);
lsfDisallowIncomingPayChan (0x10000000,
include/xrpl/protocol/LedgerFormats.h:144-145) with
featureDisallowIncoming on is tecNO_PERMISSION (:232-234),
and the same flag is ignored when the feature is off;
lsfRequireDestTag (0x00020000, LedgerFormats.h:126-127)
without sfDestinationTag is tecDST_TAG_NEEDED (:236-237);
lsfDisallowXRP (0x00080000, LedgerFormats.h:130) is
tecNO_TARGET only when featureDepositAuth is OFF (:241-243),
commented as removing a bug by piggybacking on DepositAuth;
a pseudo-account destination is tecNO_PERMISSION last
(:251-252), not amendment-gated, with the source comment
explaining that pseudo-account discriminator writes are
gated so the check tracks active amendments (:245-250).
[FAKTA] There is no deposit-authorization check at create:
verifyDepositPreauth is never called on this path, and
lsfDepositAuth (0x01000000, LedgerFormats.h:136) on the
destination does not block channel creation [ANALISIS:
deposit-auth is enforced only when value is actually claimed
to the destination, S6; harness case
create_preclaim_dst_checks_order covers the DisallowXRP half,
the deposit-auth half is documented from the absence of the
call in PayChan.cpp:200-256].

## S4. PayChanCreate doApply (PayChan.cpp:258-328)

[FAKTA] A missing source account here is tefINTERNAL
(:261-264). With fixPayChanCancelAfter on, a present
sfCancelAfter strictly before parentCloseTime is tecEXPIRED
(:266-271): after() is strict, so CancelAfter exactly equal
to close time still creates. With the fix off, a CancelAfter
in the past creates successfully and the channel is then
closed by the first fund/claim touch (S5/S6) [ANALISIS].
[FAKTA] Entry fields (:284-297): sfAmount = tx amount,
sfBalance = amount zeroed, sfAccount, sfDestination,
sfSettleDelay, sfPublicKey copied; sfCancelAfter, sfSourceTag
and sfDestinationTag copied as optionals; sfSequence =
getSeqValue() only under fixIncludeKeyletFields (:294-297).
No sfExpiration is set at create; expiration appears only
through fund extension or a source close request (S5/S6).
[FAKTA] The entry is inserted before either directory insert
(:299), then the owner directory (:302-310), then — only
under fixPayChanRecipientOwnerDir — the recipient directory
with sfDestinationNode recorded (:313-320). Either directory
failure returns tecDIR_FULL (:308, :318) with the entry (and,
for the recipient failure, the owner-directory entry) already
written and the owner's balance and owner count not yet
adjusted [ANALISIS: partial-mutation shape; whether it
commits is a framework question, see What this does not
prove; harness case create_apply_dir_full_partial].
[FAKTA] On success the owner's balance is reduced by the
full amount and owner count incremented by 1 (:323-325). The
recipient's owner count is not incremented even when the
channel is placed in the recipient directory [ANALISIS from
:313-325: only the source sle is adjusted; this is what makes
the recipient-side account-delete obligation in S7 asymmetric
in cost but not in effect].

## S5. PayChanFund (PayChan.cpp:345-425)

[FAKTA] Preflight (:345-352) is the amount test only:
non-XRP or amount <= 0 is temBAD_AMOUNT. There is no
preclaim override, so existence, ownership, expiry, reserve
and destination checks all run in doApply in this order:
existence, expiry-close, ownership, expiration extension,
reserve/funds, destination existence.
[FAKTA] A missing channel is tecNO_ENTRY (:357-360) — note
claim uses tecNO_TARGET for the same situation (S6)
[ANALISIS: inconsistent codes for one condition across the
two transactors]. If sfCancelAfter or sfExpiration is present
and closeTime >= that mark, fund closes the channel via
closeChannel and returns its result (:367-374), before the
ownership check: any account can trigger the close of an
expired channel by funding it, the fund amount is not added,
and the result is tesSUCCESS on a clean close (harness case
fund_missing_and_expired_close_anyone). Equality closes:
closeTime == expiration is already expired here.
[FAKTA] Only the channel owner (sfAccount) may fund or
extend; anyone else is tecNO_PERMISSION (:376-378), checked
after the expiry-close, so a non-owner funding a live channel
fails but a non-owner funding an expired channel succeeds by
closing it [ANALISIS].
[FAKTA] Expiration extension (:380-392): the minimum allowed
expiration is closeTime + sfSettleDelay, except that an
existing expiration earlier than that minimum replaces the
minimum with itself (:382-387). An sfExpiration below the
minimum is temBAD_EXPIRATION (:388-389) — a tem code returned
from doApply. Equality with the minimum passes. The
grandfather clause means an existing early expiration can be
re-set to itself, or extended to any value between itself and
closeTime + settleDelay, values a fresh extension could not
choose (harness case fund_expiration_grandfather_existing).
The new expiration is written and the entry updated (:390-391)
before the reserve and destination checks, so a later
tecINSUFFICIENT_RESERVE / tecUNFUNDED / tecNO_DST return
leaves the extension already written in the apply view
[ANALISIS: partial-mutation shape; harness case
fund_extension_partial_before_reserve].
[FAKTA] Reserve is accountReserve(ownerCount) without +1
(:400-402) — funding creates no new object. Balance below
reserve is tecINSUFFICIENT_RESERVE (:404-405), below
reserve + amount is tecUNFUNDED (:407-408), equalities pass.
A missing source account is tefINTERNAL (:395-396), checked
after extension. A destination account that no longer exists
is tecNO_DST (:411-415), checked after reserve; there is no
deposit-auth, DisallowIncomingPayChan, dest-tag or
pseudo-account recheck on fund [ANALISIS from :354-425].
[FAKTA] On success sfAmount increases by the fund amount and
the owner's balance decreases by the same amount; owner count
is unchanged (:418-422). sfBalance (already paid) is not
touched, so funding reopens headroom between sfBalance and
sfAmount for further claims [ANALISIS].

## S6. PayChanClaim (PayChan.cpp:429-616)

### Preflight (:443-495)

Branch order is balance amount, claim amount, balance-vs-amount,
close/renew conflict, signature block, credential fields.
[FAKTA] A present sfBalance that is non-XRP or <= 0 is
temBAD_AMOUNT (:446-448); same for a present sfAmount
(:450-452); sfBalance > sfAmount with both present is
temBAD_AMOUNT (:454-455). tfClose and tfRenew together are
temMALFORMED (:458-462), checked before the signature, so a
close+renew claim with a bad signature returns temMALFORMED
[ANALISIS from order].
[FAKTA] Signature block (:464-488): a present sfSignature
requires sfPublicKey and sfBalance, else temMALFORMED
(:466-467). The authorized amount is sfAmount if present,
else sfBalance (:472-473); sfBalance above the authorized
amount is temBAD_AMOUNT (:475-477) — unreachable given the
earlier sfBalance > sfAmount test and the sfAmount-absent
default [ANALISIS: dead branch, kept as defence]. The
sfPublicKey shape test runs next, temMALFORMED
(:480-481), then verification: the signed message is
serializePayChanAuthorization — HashPrefix
paymentChannelClaim ('C','L','M' with zero low byte,
include/xrpl/protocol/HashPrefix.h:31-37,86-87), the 32-byte
channel key, and the authorized amount in drops as uint64
(include/xrpl/protocol/PayChan.h:30-39) — verified with
canonical=true, failure temBAD_SIGNATURE (:483-487).
verify() dispatches on key type: secp256k1 hashes with
sha512Half and requires fully canonical ECDSA; ed25519
requires a canonical signature and strips the 0xED prefix
byte (src/libxrpl/protocol/PublicKey.cpp:289-318). The
signature therefore authorizes a cumulative balance ceiling
(the authorized amount), not the delta being claimed, and it
binds the channel ID but no expiry, ledger, or claimant
[ANALISIS from the message shape]. A signature is checked in
preflight even when the claimant is the channel owner and no
signature was needed (comment :468-470).
[FAKTA] Credential fields are checked last
(:490-492): credentials::checkFields returns temMALFORMED for
an empty sfCredentialIDs array, more than 8 IDs
(maxCredentialsArraySize, include/xrpl/protocol/Protocol.h:247),
or duplicates (src/libxrpl/ledger/CredentialHelpers.cpp:125-153).
A bad signature therefore masks malformed credential fields
[ANALISIS from order; harness case
claim_preflight_credentials_fields_last].

### Preclaim (:497-509)

[FAKTA] With featureCredentials off, claim preclaim is the
base Transactor::preclaim (tesSUCCESS). With it on,
credentials::valid checks each named credential exists,
belongs to the tx account, and is accepted, else
tecBAD_CREDENTIALS (CredentialHelpers.cpp:155-190); expiry is
explicitly deferred to doApply. No channel existence or
balance check runs in preclaim.

### doApply (:511-616)

Branch order is existence, expiry-close, party check, balance
block, renew, close.
[FAKTA] A missing channel is tecNO_TARGET (:514-517),
unlike fund's tecNO_ENTRY. CancelAfter/expiration at or
before closeTime (>=) closes the channel and returns the
close result before the party check (:523-532): any third
party can close an expired channel with a claim, and no
balance is paid out by that claim even if it carries one
[ANALISIS: the requested balance block never runs; harness
case claim_apply_expired_close_anyone_equality].
[FAKTA] A claimant who is neither source nor destination is
tecNO_PERMISSION (:534-535). Only the two channel parties
can claim, renew, or close a live channel.
[FAKTA] Balance block (:537-587), in order: destination
claiming a balance without sfSignature is temBAD_SIGNATURE
(:543-544) — a tem code from doApply; the source needs no
signature. If a signature is present, tx sfPublicKey must
equal the channel's stored sfPublicKey, else temBAD_SIGNER
(:546-551), so a valid signature from any other key fails
here even though preflight verified it. Requested balance
above sfAmount is tecUNFUNDED_PAYMENT (:553-554); requested
balance at or below the current sfBalance is also
tecUNFUNDED_PAYMENT (:556-558): claims are strictly
monotonic, an equal re-claim pays nothing and fails, and
over-claim and nothing-new are indistinguishable by code
[ANALISIS]. A missing destination account is tecNO_DST
(:560-562), checked after the bounds. lsfDisallowXRP is
tecNO_TARGET only when featureDepositAuth is off AND the
claimant is the source (:566-569); a destination claiming
for itself is never blocked by its own DisallowXRP flag.
[FAKTA] Deposit-auth on claim: with featureDepositAuth on,
verifyDepositPreauth(tx, view, txAccount, dst, sled) runs
(:571-577) with the claimant as the deposit source.
verifyDepositPreauth (CredentialHelpers.cpp:360-394) returns
tecEXPIRED if named credentials include an expired one;
otherwise, if the destination has lsfDepositAuth and
claimant != destination, it requires a deposit-preauth entry
or credential authorization, else tecNO_PERMISSION. So a
destination claiming to itself always passes, while a source
pushing a claim to a deposit-auth destination needs
preauthorization or credentials (harness case
claim_apply_deposit_auth). This is the only deposit-auth
enforcement in the channel lifecycle; create and fund have
none (S3, S5) [ANALISIS].
[FAKTA] Payment: sfBalance is set to the requested balance
and the destination is credited only the delta
(requested - previous sfBalance) (:579-586). The channel
sfAmount is not reduced; the invariant-relevant remainder is
sfAmount - sfBalance (S7).
[FAKTA] Renew (:589-595) runs after the balance block: only
the source may renew, anyone else tecNO_PERMISSION
(:591-592) — but a destination claim carrying both a balance
and tfRenew has already been paid by the time the renew
check fails [ANALISIS: partial-mutation shape; harness case
claim_renew_src_only_clears_expiration_not_cancelafter].
Renew clears sfExpiration only; sfCancelAfter is untouched,
so renew cannot save a channel from its CancelAfter.
[FAKTA] Close (:597-613): if the claimant is the destination,
or the channel is dry (sfBalance == sfAmount after any
balance block), the channel closes immediately via
closeChannel (:600-602). Otherwise — source closing a
non-dry channel — sfExpiration is set to closeTime +
sfSettleDelay, but only if there is no current expiration or
the current one is later than that settle expiration
(:604-612): an earlier existing expiration is kept, never
extended by a close request. The channel then stays open
until that expiration, giving the destination the settle
delay to present a superior claim; a settle delay of 0 sets
expiration to closeTime, so the next touch closes it
[ANALISIS]. tfClose with no balance from the source on a dry
channel and tfClose from the destination are the two
immediate-close paths; there is no immediate source close of
a funded channel [ANALISIS from :597-613].

## S7. closeChannel, account-delete, invariant

[FAKTA] closeChannel (PayChan.cpp:116-168): removes the
channel from the source owner directory, failure
tefBAD_LEDGER (:125-135); removes it from the recipient owner
directory only if sfDestinationNode is present AND
fixPayChanRecipientOwnerDir is currently enabled, failure
tefBAD_LEDGER (:138-150) — a channel created with the fix on
and closed with it off leaves the recipient directory entry
behind [ANALISIS from the gate shape]. A missing source
account is tefINTERNAL (:153-155). The source is refunded
sfAmount - sfBalance, owner count decremented by 1
(:160-163), and the entry erased (:166). The destination
keeps everything already claimed; closing never claws back
sfBalance [ANALISIS].
[FAKTA] Account-delete obligation: ltPAYCHAN is absent from
nonObligationDeleter (DeleteAccount.cpp:197-226), whose
default returns nullptr, so an owner-directory channel makes
DeleteAccount preclaim return tecHAS_OBLIGATIONS
(DeleteAccount.cpp:351-352). That covers the source always,
and the destination too when fixPayChanRecipientOwnerDir put
the channel in the recipient directory (S4) [ANALISIS:
recipient deletion is blocked by a channel it did not create
and cannot close early except by tfClose claim, S6].
[FAKTA] Invariant XRPNotCreated counts a channel at
sfAmount - sfBalance before and after, ignoring the after
value on deletion (InvariantCheck.cpp:176-232): the
already-claimed sfBalance is accounted on the destination
account root, the remainder in the channel, and the refund
on close moves the remainder back to the source root
[ANALISIS: conservation shape; harness case
invariant_xrp_not_created_paychan]. There is no
paychan-specific amount invariant analogous to a zero-amount
check in the visited invariant code; amount positivity is
enforced at create/fund preflight instead [ANALISIS from
InvariantCheck.cpp:176-232 and S2/S5].

## S8. Result codes

[FAKTA] Exact values (include/xrpl/protocol/TER.h):
temMALFORMED -299 (:87), temBAD_AMOUNT -298,
temBAD_EXPIRATION -296, temBAD_SIGNATURE -282,
temDST_IS_SRC -279, temDISABLED -273, temBAD_SIGNER -272
(:115), tefBAD_LEDGER -195 (:170), tefINTERNAL -192 (:173),
terNO_ACCOUNT -96 (:217), tesSUCCESS 0 (:244),
tecUNFUNDED_PAYMENT 104 (:285), tecDIR_FULL 121 (:287),
tecNO_DST 124 (:290), tecUNFUNDED 129 (:295), tecNO_TARGET
138 (:304), tecNO_PERMISSION 139 (:305), tecNO_ENTRY 140
(:306), tecINSUFFICIENT_RESERVE 141 (:307),
tecDST_TAG_NEEDED 143 (:309), tecEXPIRED 148 (:314),
tecHAS_OBLIGATIONS 151 (:317), tecBAD_CREDENTIALS 193
(:359). [ESTIMASI] Harness constants digest
`d22da6c33298419daf7f55aaa0406e4c20c41fadb7611205c99c235685d00e54`
is the SHA-256 of the canonical JSON of the harness
CONSTANTS object; it is a model fingerprint, not a source
value.

## Negative cases summary

[FAKTA] Zero/negative/non-XRP create or fund amount
temBAD_AMOUNT; self-channel temDST_IS_SRC; bad public-key
shape temMALFORMED; insufficient reserve
tecINSUFFICIENT_RESERVE before tecUNFUNDED, equalities pass;
missing destination tecNO_DST; DisallowIncomingPayChan
tecNO_PERMISSION (feature-gated); dest-tag tecDST_TAG_NEEDED;
DisallowXRP tecNO_TARGET only with DepositAuth off; pseudo
destination tecNO_PERMISSION; past CancelAfter tecEXPIRED
only with fixPayChanCancelAfter on and strictly past;
directory full tecDIR_FULL after entry insert; fund missing
channel tecNO_ENTRY; fund by non-owner tecNO_PERMISSION;
early expiration extension temBAD_EXPIRATION with the
grandfather exception; claim balance/amount zero or
balance > amount temBAD_AMOUNT; close+renew temMALFORMED;
signature without key/balance temMALFORMED; bad signature
temBAD_SIGNATURE in preflight; wrong signer key
temBAD_SIGNER in doApply; destination balance claim without
signature temBAD_SIGNATURE; over-balance and non-increasing
claims both tecUNFUNDED_PAYMENT; third-party claim
tecNO_PERMISSION; deposit-auth destination without
preauthorization tecNO_PERMISSION, expired credential
tecEXPIRED; credential IDs with featureCredentials off
temDISABLED at the generic gate; account delete with a
channel tecHAS_OBLIGATIONS. Each is a harness case or a
documented-only row in INDEX.md.

## What this does not prove

[ANALISIS] This pack traces source at one pinned commit and
models branch order in Python. It does not execute postfiatd,
does not observe any ledger or live amendment activation
state, and does not prove fee, sequence, signature-of-the-
transaction, or load behaviour, which live in the generic
transactor framework outside the cited files. Keylet hashing,
signature cryptography, directory mechanics and reserve
pricing (accountReserve) are documented from their call sites,
not re-derived. Partial-mutation flags mark writes that
precede a later failure return in the apply view; whether
such a failure commits or rolls back is a framework property
this pack does not establish. Amendment Supported/vote
defaults are source defaults, not activation claims; gated
branches are reported for both states. Timing claims use
parentCloseTime semantics as written; no claim is made about
close-time accuracy or ledger cadence on any network.
