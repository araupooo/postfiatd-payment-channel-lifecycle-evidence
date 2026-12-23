# Claim index — payment channel lifecycle

Pinned postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
Paths: transactors `src/xrpld/app/tx/detail/`, macros
`include/xrpl/protocol/detail/`, helpers as cited.

| Claim | Citation; harness case | Status |
|---|---|---|
| Tx types 13/14/15, fields, delegatable, uint256{} feature (S1) | transactions.macro:206-217,220-228,231-242; constants_and_types | documented-only |
| Entry ltPAYCHAN 0x0078 required/optional (S1) | ledger_entries.macro:369-385; constants_and_types | documented-only |
| Keylet namespace 'x', inputs (src, dst, seq); fund/claim raw sfChannel (S1) | Indexes.h:238-240; Indexes.cpp:79,402-408; PayChan.cpp:276-280,357,514; keylet_namespace_and_inputs | verified |
| Feature defaults PayChanCancelAfter/RecipientOwnerDir/DepositAuth/Credentials/DisallowIncoming/IncludeKeyletFields/fix1543 (S1) | features.macro:38,54,61,92,111,121,124,151; constants_and_types | documented-only |
| Generic gate order; claim CredentialIDs needs featureCredentials (S1,S6) | Transactor.h:410-435; PayChan.cpp:429-434; generic_gate_order_claim_credentials | verified |
| Flags masks fix1543 universal vs claim mask vs allow-any (S1) | PayChan.cpp:178-183,338-343,436-441; TxFlags.h:60-63,134-136; flags_masks_fix1543 | verified |
| after() strict vs fund/claim >= expiry (S1,S4-S6) | View.h:1193-1199; View.cpp:3955-3959; PayChan.cpp:266-271,367-374,525-532; create_apply_cancelafter_fix_gate | verified |
| Public key shape 33 bytes 0xED/0x02/0x03 (S2,S6) | PublicKey.cpp:223-237; public_key_type_bounds | verified |
| Create preflight amount, dst-is-src, pubkey order (S2) | PayChan.cpp:185-198; create_preflight_amount_dst_pubkey_order | verified |
| Create settle delay / CancelAfter unvalidated in preflight (S2) | PayChan.cpp:185-198; sfields.macro:76,104,107; create_preflight_settle_delay_unvalidated | verified |
| Create reserve ownerCount+1, equality passes (S3) | PayChan.cpp:200-219; create_preclaim_reserve_equality | verified |
| Create reserve masks destination checks (S3) | PayChan.cpp:208-227; create_preclaim_reserve_before_dst | verified |
| Create dst checks: disallow-incoming gated, tag, DisallowXRP DepositAuth-off, pseudo last (S3) | PayChan.cpp:221-253; LedgerFormats.h:126-145; create_preclaim_dst_checks_order | verified |
| No deposit-auth check at create (S3) | PayChan.cpp:200-256 (no verifyDepositPreauth call) | documented-only |
| Create CancelAfter tecEXPIRED only fix on, strict, equality creates (S4) | PayChan.cpp:266-271; create_apply_cancelafter_fix_gate | verified |
| Create entry fields, sfSequence/sfDestinationNode gates, owner+1 (S4) | PayChan.cpp:284-325; create_apply_success_nodes_fields | verified |
| Create entry inserted before dirs; tecDIR_FULL partials (S4) | PayChan.cpp:299-320; create_apply_dir_full_partial | verified |
| Fund preflight amount only; no preclaim override (S5) | PayChan.cpp:345-352; PayChan.h:56-78; Transactor.h:232-238; fund_preflight_amount | verified |
| Fund missing tecNO_ENTRY; expired >= closes for anyone, amount not added (S5) | PayChan.cpp:357-374; fund_missing_and_expired_close_anyone | verified |
| Fund owner-only after expiry-close (S5) | PayChan.cpp:367-378; fund_owner_only_after_expiry_check | verified |
| Fund expiration minimum close+settleDelay, equality passes (S5) | PayChan.cpp:380-392; fund_expiration_extension_min | verified |
| Fund grandfather earlier existing expiration (S5) | PayChan.cpp:382-389; fund_expiration_grandfather_existing | verified |
| Fund extension written before reserve/dst failures (S5) | PayChan.cpp:380-415; fund_extension_partial_before_reserve | verified |
| Fund reserve ownerCount (no +1), equality passes (S5) | PayChan.cpp:395-408; fund_reserve_owner_count_not_plus_one | verified |
| Fund dst tecNO_DST after reserve; no deposit-auth recheck (S5) | PayChan.cpp:411-415; fund_dst_missing_after_reserve_no_depositauth | verified |
| Fund success sfAmount up, owner unchanged (S5) | PayChan.cpp:418-422; fund_success_amount_owner_unchanged | verified |
| Claim preflight balance/amount bounds and order (S6) | PayChan.cpp:446-455; claim_preflight_amounts_order | verified |
| Claim close+renew temMALFORMED before signature (S6) | PayChan.cpp:458-462; claim_preflight_close_renew_malformed | verified |
| Claim signature needs pubkey+balance (S6) | PayChan.cpp:464-467; claim_preflight_signature_requirements | verified |
| Claim auth amount, message shape, canonical verify, temBAD_SIGNATURE (S6) | PayChan.cpp:472-487; protocol/PayChan.h:30-39; HashPrefix.h:31-37,86-87; PublicKey.cpp:289-318; claim_preflight_signature_verify_and_auth_amount | verified |
| Claim credential fields last, empty/>8/dup temMALFORMED (S6) | PayChan.cpp:490-492; CredentialHelpers.cpp:125-153; Protocol.h:247; claim_preflight_credentials_fields_last | verified |
| Claim preclaim credentials gate, tecBAD_CREDENTIALS (S6) | PayChan.cpp:497-509; CredentialHelpers.cpp:155-190; claim_preclaim_credentials_gate | verified |
| Claim missing tecNO_TARGET; third party tecNO_PERMISSION (S6) | PayChan.cpp:514-535; claim_apply_missing_and_third_party | verified |
| Claim expired >= closes for anyone, balance unpaid (S6) | PayChan.cpp:523-532; claim_apply_expired_close_anyone_equality | verified |
| Claim dst needs signature, src does not (S6) | PayChan.cpp:543-544; claim_apply_dst_needs_signature_src_does_not | verified |
| Claim signer key must equal stored sfPublicKey temBAD_SIGNER (S6) | PayChan.cpp:546-551; claim_apply_wrong_signer_key | verified |
| Claim bounds monotonic, over/equal both tecUNFUNDED_PAYMENT (S6) | PayChan.cpp:553-558; claim_apply_balance_bounds_monotonic | verified |
| Claim dst missing, DisallowXRP src-only DepositAuth-off (S6) | PayChan.cpp:560-569; claim_apply_dst_missing_and_disallowxrp | verified |
| Claim deposit-auth claimant-as-source, dst self passes, tecEXPIRED credential (S6) | PayChan.cpp:571-577; CredentialHelpers.cpp:360-394; claim_apply_deposit_auth | verified |
| Claim delta payment, sfBalance set (S6) | PayChan.cpp:579-586; claim_apply_delta_payment | verified |
| Claim renew src-only, clears expiration not CancelAfter, after payment (S6) | PayChan.cpp:589-595; claim_renew_src_only_clears_expiration_not_cancelafter | verified |
| Claim close dst/dry immediate (S6) | PayChan.cpp:597-602; claim_close_dst_or_dry_immediate | verified |
| Claim src close settle-delay expiration, earlier kept (S6) | PayChan.cpp:604-612; claim_close_src_settle_delay_expiration | verified |
| closeChannel refund amount-balance, owner-1, dir gates tefBAD_LEDGER (S7) | PayChan.cpp:116-168; close_channel_refund_owner_dir | verified |
| Account-delete obligation ltPAYCHAN tecHAS_OBLIGATIONS (S7) | DeleteAccount.cpp:197-226,351-352; account_delete_obligation | verified |
| Invariant XRPNotCreated amount-balance (S7) | InvariantCheck.cpp:176-232; invariant_xrp_not_created_paychan | verified |
| Lifecycle create/claim/close, create/fund/expire | PayChan.cpp:258-328,354-425,511-616; lifecycle_* cases | verified |
| Exact TER values (S8) | TER.h:87,115,170,173,217,244,285-359; exact_result_codes | documented-only |
| Constants digest full SHA-256 | harness/model.py; constants_canonical_sha256_full | verified |
