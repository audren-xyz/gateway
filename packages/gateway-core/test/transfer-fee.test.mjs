/**
 * The gross-up of a relay fee paid in a Token-2022 mint with a transfer fee, against a brute-force search.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { ASSET_KIND, assetVaultPda, deriveAssetId, vaultAtaPda, vaultAuthPda } from "@audren-xyz/sdk";
import {
  computeToken2022TransferFee,
  createGmaAddressDeriver,
  DEFAULT_PROGRAM_ID,
  GatewayPolicyEngine,
  grossUpForToken2022Fee,
  parseOnChainMintData,
  SolanaRpcMintInspector,
  TOKEN_2022_PROGRAM_ID,
  WSOL_MINT,
} from "../dist/index.js";
import { b64, post, rentInspector } from "./fixtures.mjs";
import { BASE_FEE, directExit, liveGateway, mockChain, newKey, PID, relayVault, tokenAccountData, vaultAccountData } from "./relay-harness.mjs";

const U64_MAX = 0xffff_ffff_ffff_ffffn;

/** `spl-token-2022` `TransferFee::calculate_fee`, written out from its source: ceil(amount x bps / 10,000), at most `max`. */
function referenceFee(amount, bps, max) {
  if (bps === 0 || amount === 0n) return 0n;
  let fee = (amount * BigInt(bps)) / 10_000n;
  if (fee * 10_000n < amount * BigInt(bps)) fee += 1n;
  return fee < max ? fee : max;
}
const netOf = (gross, bps, max) => gross - referenceFee(gross, bps, max);

/** A Token-2022 mint whose transfer fee changes at `newerEpoch`. */
function feeMint({ olderBps, olderMax, newerBps, newerMax, newerEpoch }) {
  const data = new Uint8Array(166 + 4 + 108);
  data[44] = 6;
  data[45] = 1;
  data[165] = 1;
  const dv = new DataView(data.buffer);
  dv.setUint16(166, 1, true);
  dv.setUint16(168, 108, true);
  const at = 170 + 72;
  dv.setBigUint64(at + 8, olderMax, true);
  dv.setUint16(at + 16, olderBps, true);
  dv.setBigUint64(at + 18, newerEpoch, true);
  dv.setBigUint64(at + 26, newerMax, true);
  dv.setUint16(at + 34, newerBps, true);
  return data;
}

test("F1: the gross-up is the smallest amount that covers the fee, for every rate, cap and amount (brute force)", () => {
  const rates = [0, 1, 7, 100, 333, 2_500, 5_000, 6_667, 9_000, 9_900, 9_990, 9_998, 9_999, 10_000];
  for (const bps of rates) {
    for (const max of [0n, 1n, 2n, 3n, 10n, 57n, 400n]) {
      for (let net = 0n; net <= 60n; net++) {
        let expected = net;
        while (netOf(expected, bps, max) < net) expected += 1n; // Ends: a capped fee takes at most `max`.
        const label = `${net} net at ${bps} bps, at most ${max}`;
        assert.equal(grossUpForToken2022Fee(net, bps, max), expected, label);
        assert.equal(computeToken2022TransferFee(expected, bps, max), referenceFee(expected, bps, max), label);
      }
    }
  }
});

test("F1: the gross-up is exact up to the u64 limits", () => {
  const amounts = [1n, 2n, 9_999n, 10_000n, 10_001n, 1_000_000_007n, 2n ** 53n + 1n, 2n ** 63n, U64_MAX - 1n, U64_MAX];
  for (const bps of [1, 50, 9_999, 10_000]) {
    for (const max of [0n, 1n, 5_000n, 2n ** 40n, U64_MAX]) {
      for (const net of amounts) {
        const gross = grossUpForToken2022Fee(net, bps, max);
        const label = `${net} net at ${bps} bps, at most ${max}: ${gross}`;
        assert.ok(netOf(gross, bps, max) >= net, `covers the fee: ${label}`);
        assert.ok(gross === net || netOf(gross - 1n, bps, max) < net, `and one less does not: ${label}`);
      }
    }
  }
});

test("F1: a 100% fee is answered at once: the capped amount, or an error when nothing caps it", () => {
  assert.equal(grossUpForToken2022Fee(10_000n, 10_000, 5_000n), 15_000n);
  assert.equal(grossUpForToken2022Fee(10_000n, 10_000, 0n), 10_000n);
  assert.equal(grossUpForToken2022Fee(10_000n, 10_000, U64_MAX), 10_000n + U64_MAX);
  assert.throws(() => grossUpForToken2022Fee(10_000n, 10_000), /nothing for the recipient/);
  assert.equal(grossUpForToken2022Fee(10_000n, 9_999), 100_000_000n);
});

test("F1: both sides of a scheduled fee change are grossed up at the rate of their epoch", () => {
  const data = feeMint({ olderBps: 0, olderMax: 0n, newerBps: 10_000, newerMax: 1_000_000n, newerEpoch: 700n });
  const at = (epoch) => parseOnChainMintData("Mint", TOKEN_2022_PROGRAM_ID, data, epoch);
  const before = at(699n);
  assert.deepEqual([before.transferFeeBps, before.scheduledTransferFeeBps], [0, 10_000]);
  assert.equal(grossUpForToken2022Fee(500n, before.transferFeeBps, before.transferFeeMax), 500n);
  for (const epoch of [700n, 701n]) {
    const after = at(epoch);
    assert.equal(after.transferFeeBps, 10_000);
    assert.equal(grossUpForToken2022Fee(500n, after.transferFeeBps, after.transferFeeMax), 1_000_500n);
  }
  const unknown = at(undefined);
  assert.equal(unknown.transferFeeEpochUnknown, true);
});

test("F1: a quote in a mint whose issuer set a 100% fee is answered, and covers the fee", async () => {
  const mint = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
  const data = feeMint({ olderBps: 10_000, olderMax: 2n ** 62n, newerBps: 10_000, newerMax: 2n ** 62n, newerEpoch: 1n });
  const addrs = createGmaAddressDeriver(DEFAULT_PROGRAM_ID);
  const plain = rentInspector();
  const policy = new GatewayPolicyEngine({
    cluster: "mainnet-beta",
    programId: DEFAULT_PROGRAM_ID,
    poolPda: addrs.maspPoolPda,
    poolConfigPda: addrs.poolConfigPda,
    feePayer: WSOL_MINT,
    mintPolicy: "any",
    pricingMode: "cost-recovery",
    solPriceUsd: 160,
    mintRates: { [mint]: { usdPrice: 1 } },
    corsOrigins: ["*"],
    inspector: { ...plain, inspectMint: async (m) => (m === mint ? parseOnChainMintData(m, TOKEN_2022_PROGRAM_ID, data, 5n) : plain.inspectMint(m)) },
  });
  const quote = await policy.quoteAsync({ operation: "spend", mint });
  assert.equal(quote.transferFeeBps, 10_000);
  assert.ok(BigInt(quote.totalFeeAtomic) > 2n ** 62n);
});

/** A gateway paid in a token whose issuer raises its transfer fee from nothing to 90% (at most 1,000,000 units) in epoch 700. */
function feeTokenGateway(epochStart, { slotsLeft = 1, tellsSlot = false } = {}) {
  const mint = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
  const token = { mint, tokenProgram: TOKEN_2022_PROGRAM_ID, extensions: [[2, new Uint8Array(8)]] };
  const accounts = new Map();
  const missing = new Set();
  const chain = mockChain({ accounts, missing });
  const { fetch } = chain;
  let epoch = epochStart;
  chain.fetch = async (url, init) => {
    const { id, method, params } = JSON.parse(String(init.body));
    const answer = (result) => Response.json({ jsonrpc: "2.0", id, result });
    const slotIndex = epoch < 700 ? 432_000 - slotsLeft : 1;
    if (method === "getEpochInfo") return answer({ epoch, slotsInEpoch: 432_000, slotIndex, ...(tellsSlot ? { absoluteSlot: epoch * 432_000 + slotIndex, blockHeight: chain.height } : {}) });
    if (method === "getSignatureStatuses" && chain.landsAt !== undefined) {
      return answer({ context: { slot: chain.landsAt }, value: [chain.pending.has(params[0][0]) ? null : { slot: chain.landsAt, err: null, confirmationStatus: "confirmed" }] });
    }
    if (method === "getMinimumBalanceForRentExemption") return answer((params[0] + 128) * 2_575);
    return fetch(url, init);
  };
  const gw = liveGateway({
    chain, pricingMode: "cost-recovery",
    policy: { inspector: new SolanaRpcMintInspector("https://rpc.test", chain.fetch), mintRates: { [mint]: { usdPrice: 1 } }, solPriceUsd: 1 },
  });
  const assetId = deriveAssetId(mint, 9);
  const recipient = newKey();
  const mintData = feeMint({ olderBps: 0, olderMax: 0n, newerBps: 9_000, newerMax: 1_000_000n, newerEpoch: 700n });
  mintData[44] = 9;
  const feeAta = gw.policy.resolveFeeAta(mint, TOKEN_2022_PROGRAM_ID);
  accounts.set(mint, { owner: TOKEN_2022_PROGRAM_ID, lamports: 1_500_000n, data: mintData });
  accounts.set(recipient, tokenAccountData({ ...token, owner: newKey() }));
  accounts.set(assetVaultPda(PID, 0, assetId).address, vaultAccountData({ mint, decimals: 9, tokenProgram: TOKEN_2022_PROGRAM_ID, assetKind: ASSET_KIND.TOKEN_2022 }));
  accounts.set(vaultAtaPda(PID, 0, assetId).address, tokenAccountData({ ...token, owner: vaultAuthPda(PID, 0, assetId).address }));
  /** What the gateway's fee account is like; `null` for one that does not exist. */
  const feeAccount = (state) => {
    if (state === null) return void missing.add(feeAta);
    missing.delete(feeAta);
    accounts.set(feeAta, tokenAccountData({ ...token, owner: gw.op.publicKey, ...state }));
  };
  feeAccount({});
  return {
    ...gw, accounts, feeAta, feeAccount,
    nextEpoch: () => { epoch += 1; },
    quote: async () => { const res = await gw.handler(post("/v1/quote", { operation: "exit", mint, nOut: 0 })); return { http: res.status, ...(await res.json()) }; },
    exit: async (fee, extra = {}) => {
      const ix = directExit(gw.op, { nfByte: 0x61, token: true, recipient, fee, extra: { assetKind: ASSET_KIND.TOKEN_2022, assetId, mint, tokenProg: TOKEN_2022_PROGRAM_ID, feeDest: feeAta } });
      const res = await relayVault(gw.handler, "exit", ix, { proofBase64: b64(new Uint8Array(15_103).fill(7)), ...extra });
      return { http: res.status, ...(await res.json()) };
    },
  };
}

test("A quoted fee is honoured when the token's transfer fee rises before the relay, and counts as what still reaches the operator", async () => {
  for (const rises of [false, true]) {
    const gw = feeTokenGateway(rises ? 699 : 650);
    const spentOnPages = 1_000_000;
    await gw.policy.hold("pages", { part: "ledger", txFee: BigInt(spentOnPages), maxTxs: 1, rent: 0n, repaid: 0n, ledgerOpens: [], ledgerCredit: 0n });
    const quote = await gw.quote();
    const gross = BigInt(quote.totalFeeAtomic);
    if (rises) gw.nextEpoch();
    const body = await gw.exit(gross, { quoteId: quote.quoteId });
    assert.equal(body.status, "confirmed", JSON.stringify(body));
    const net = rises ? gross - computeToken2022TransferFee(gross, 9_000, 1_000_000n) : gross;
    // One atomic unit is one lamport here.
    const cost = BASE_FEE * BigInt(gw.chain.sent.length);
    const recovered = cost - (await gw.policy.getDailySponsoredLamports("relay")) + BigInt(spentOnPages) - (await gw.policy.getDailySponsoredLamports("ledger"));
    assert.ok(recovered <= net && recovered >= net - 2n, `${recovered} counted as recovered, ${net} received`);
  }
});

test("A two-step swap is not opened when a rising transfer fee would leave less of its fee than the rent it locks", async (t) => {
  const mint = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
  const data = feeMint({ olderBps: 0, olderMax: 0n, newerBps: 9_000, newerMax: 2n ** 62n, newerEpoch: 700n });
  data[44] = 9;
  const addrs = createGmaAddressDeriver(DEFAULT_PROGRAM_ID);
  const plain = rentInspector();
  for (const pricingMode of ["cost-recovery", "subsidized"]) {
    await t.test(pricingMode, async () => {
      let now = [699n, 200_000n];
      const gateway = () => new GatewayPolicyEngine({
        cluster: "mainnet-beta", programId: DEFAULT_PROGRAM_ID, poolPda: addrs.maspPoolPda, poolConfigPda: addrs.poolConfigPda,
        feePayer: WSOL_MINT, mintPolicy: "any", pricingMode, solPriceUsd: 1, mintRates: { [mint]: { usdPrice: 1 } }, corsOrigins: ["*"],
        inspector: { ...plain, inspectMint: async (m) => (m === mint ? parseOnChainMintData(m, TOKEN_2022_PROGRAM_ID, data, ...now) : plain.inspectMint(m)) },
      });
      const ask = (policy) => policy.quoteAsync({ operation: "heavy_swap", mint, nOut: 1, extraAtaCount: 2 });
      const open = (policy, q, fee = BigInt(q.totalFeeAtomic)) => policy.checkRelay({
        operation: "heavy_swap", suiteId: q.suiteId, quoteId: q.quoteId, feeMint: mint, feeDest: q.feeAta, feeTokenProgram: TOKEN_2022_PROGRAM_ID,
        feeAmount: fee, nOut: 1, kemCount: 0, missingAtaCount: 2, proofBytes: 15_103,
      });
      const policy = gateway();
      const early = await ask(policy);
      assert.ok((await open(policy, early)).repaid >= BigInt(early.escrowTicketRentLamports), "the fee does not change before the swap is open");

      now = [699n, 500n];
      await assert.rejects(ask(gateway()), (e) => e.status === 422 && e.code === "UNPRICED_MINT" && /about to rise/.test(e.message));
      await assert.rejects(open(policy, early), (e) => e.status === 402 && e.code === "INSUFFICIENT_FEE" && /Nothing was sent/.test(e.message));

      now = [700n, 432_000n];
      await assert.rejects(open(policy, early), (e) => e.status === 402 && e.code === "INSUFFICIENT_FEE" && /quote again/.test(e.message));
      const later = gateway();
      const again = await ask(later);
      const terms = await open(later, again);
      assert.ok(terms.repaid >= BigInt(again.escrowTicketRentLamports) + BigInt(again.ataCreationRentLamports), "a new quote takes the new transfer fee into account");
      await open(policy, early, BigInt(again.totalFeeAtomic));
    });
  }
});

test("A fee account that cannot take the fee is found out by the quote, by the relay and by the last look before the upload", async (t) => {
  for (const [what, broken] of [
    ["is frozen", { state: 2 }],
    ["belongs to another mint", { mint: WSOL_MINT }],
  ]) {
    await t.test(what, async () => {
      const refused = (body) => {
        assert.deepEqual([body.http, body.error], [503, "FEE_ACCOUNT_MISSING"], JSON.stringify(body));
        assert.match(body.message, /This gateway's fee account .* no fee can be paid into it.*funds are safe/);
      };
      const gw = feeTokenGateway(700);
      const { totalFeeAtomic } = await gw.quote();
      const { relayVault: run } = gw.executor;
      gw.executor.relayVault = (p) => { gw.feeAccount(broken); return run.call(gw.executor, p); };
      refused(await gw.exit(BigInt(totalFeeAtomic)));
      assert.equal(gw.chain.sent.length, 0);
      assert.equal(await gw.policy.getDailySponsoredLamports("relay"), 0n);

      const later = feeTokenGateway(700);
      later.feeAccount(broken);
      refused(await later.quote());
      refused(await later.exit(BigInt(totalFeeAtomic)));
      assert.equal(later.chain.sent.length, 0);
    });
  }
});

test("A fee is counted at the transfer fee of the epoch its payment landed in, whoever learns that it landed", async (t) => {
  const boundary = 700 * 432_000;
  for (const [what, landsAt, tellsSlot, taxed] of [
    ["the slot before the fee rises", boundary - 1, true, false],
    ["the first slot of the new fee", boundary, true, true],
    ["any slot, when nobody knows where the epoch ends", boundary - 1, false, true],
  ]) {
    for (const late of [false, true]) {
      await t.test(`${what}${late ? ", learned by a lookup" : ""}`, async () => {
        const gw = feeTokenGateway(699, { slotsLeft: 900, tellsSlot });
        const { chain, policy } = gw;
        const pages = 1_000_000n;
        await policy.hold("pages", { part: "ledger", txFee: pages, maxTxs: 1, rent: 0n, repaid: 0n, ledgerOpens: [], ledgerCredit: 0n });
        chain.landsAt = landsAt;
        if (late) { gw.executor.confirmTimeoutMs = 50; chain.holdBack = (tx) => tx.instructions.some((ix) => ix.programId === PID && ix.data[0] === 0x04); }
        const quote = await gw.quote();
        const gross = BigInt(quote.totalFeeAtomic);
        const body = await gw.exit(gross, { quoteId: quote.quoteId, operationId: "op_fee" });
        assert.equal(body.status, late ? "submitted" : "confirmed", JSON.stringify(body));
        if (late) {
          chain.pending.clear();
          assert.equal((await (await gw.handler(new Request("https://gw.test/v1/operations/op_fee"))).json()).status, "confirmed");
        }
        const net = taxed ? gross - computeToken2022TransferFee(gross, 9_000, 1_000_000n) : gross;
        // One atomic unit is one lamport here.
        const cost = BASE_FEE * BigInt(chain.sent.length);
        const recovered = cost - (await policy.getDailySponsoredLamports("relay")) + pages - (await policy.getDailySponsoredLamports("ledger"));
        assert.ok(recovered <= net && recovered >= net - 2n, `${recovered} counted as recovered, ${net} received`);
      });
    }
  }
});

test("A fee account that was to be created, and by now is there and frozen, stops the relay before the upload", async () => {
  const gw = feeTokenGateway(700);
  gw.feeAccount(null);
  const quote = await gw.quote();
  assert.equal(quote.feeAtaExists, false);
  const pay = () => gw.exit(BigInt(quote.totalFeeAtomic), { quoteId: quote.quoteId });
  const refused = (body) => assert.deepEqual([body.http, body.error, gw.chain.sent.length], [503, "FEE_ACCOUNT_MISSING", 0], JSON.stringify(body));
  const { relayVault: run } = gw.executor;
  gw.executor.relayVault = (p) => { gw.feeAccount({ state: 2 }); return run.call(gw.executor, p); };
  refused(await pay()); // seen by the last look before the upload
  refused(await pay()); // and by the check of the quote
  gw.feeAccount(null);
  gw.executor.relayVault = run;
  assert.equal((await pay()).status, "confirmed", "one that is still missing is created");
});
