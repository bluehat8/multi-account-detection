// Run: node --test test/   (Node 23.6+ strips TS types natively; older: npx tsx --test test/)
import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizeDocument, normalizeEmail, normalizeIp, normalizePhone } from "../src/normalize.ts";
import { buildSignals } from "../src/signals.ts";
import { checkBenefit, claimBenefit, scoreLinks } from "../src/detect.ts";
import { MemoryStore } from "../src/store.ts";
import { partialCardSignals, stripeSignals } from "../integrations/payments.ts";
import { clientIp, oauthSignals } from "../integrations/identity.ts";

const SECRET = "test-secret-test-secret-test-secret!";

test("normalizeEmail folds gmail dots, +tags, googlemail, case", () => {
  assert.equal(normalizeEmail(" J.Doe+promo@GoogleMail.com "), "jdoe@gmail.com");
  assert.equal(normalizeEmail("j.doe+x@outlook.com"), "j.doe@outlook.com");
  assert.equal(normalizeEmail("not-an-email"), "not-an-email");
});

test("normalizePhone canonicalizes local and international forms", () => {
  assert.equal(normalizePhone("8888-1234", "505"), "+50588881234");
  assert.equal(normalizePhone("+505 8888 1234", "505"), "+50588881234");
  assert.equal(normalizePhone("00505 88881234", "52"), "+50588881234");
  assert.equal(normalizePhone("50588881234", "505"), "+50588881234");
});

test("normalizeDocument strips separators", () => {
  assert.equal(normalizeDocument("001-010190-0001a"), "0010101900001A");
});

test("normalizeIp keeps IPv4 and reduces IPv6 to /64", () => {
  assert.equal(normalizeIp("203.0.113.7"), "203.0.113.7");
  assert.equal(normalizeIp("::ffff:203.0.113.7"), "203.0.113.7");
  assert.equal(normalizeIp("2001:db8:abcd:12::1"), "2001:db8:abcd:12::/64");
  assert.equal(normalizeIp("2001:0db8:abcd:0012:ffff:1:2:3"), "2001:db8:abcd:12::/64");
});

test("buildSignals hashes deterministically and rejects weak secrets / bad device ids", () => {
  const a = buildSignals(SECRET, { email: "a.b@gmail.com", deviceId: "not-a-uuid" });
  const b = buildSignals(SECRET, { email: "ab+x@gmail.com" });
  assert.equal(a.length, 1); // invalid device id dropped
  assert.deepEqual(a, b);
  assert.throws(() => buildSignals("short", { email: "x@y.z" }));
  assert.throws(() => buildSignals(SECRET, { phone: "88881234" }), /defaultCountryCode/);
});

test("scoreLinks: card = same person, ip alone = none, crowded values ignored", () => {
  const links = scoreLinks([
    { userId: "u2", kind: "card", valueHash: "h1", shareCount: 2 },
    { userId: "u3", kind: "ip", valueHash: "h2", shareCount: 2 },
    { userId: "u4", kind: "device", valueHash: "h3", shareCount: 2 },
    { userId: "u4", kind: "email", valueHash: "h4", shareCount: 2 },
    { userId: "u5", kind: "device", valueHash: "h5", shareCount: 50 }, // shared kiosk
  ]);
  const by = Object.fromEntries(links.map((l) => [l.userId, l]));
  assert.equal(by.u2.verdict, "same_person");
  assert.equal(by.u3.verdict, "none");
  assert.equal(by.u4.verdict, "same_person"); // device 50 + email 50
  assert.equal(by.u5, undefined);
});

async function twoAccountsSameCard() {
  const store = new MemoryStore();
  const card = stripeSignals({ object: "charge", payment_method_details: { card: { fingerprint: "fp_1" } } });
  await store.addSignals("first", buildSignals(SECRET, { ...card, email: "first@gmail.com" }));
  await store.addSignals("second", buildSignals(SECRET, { ...card, email: "second@gmail.com" }));
  return store;
}

test("first account keeps the trial, the linked second one is denied", async () => {
  const store = await twoAccountsSameCard();
  assert.equal((await claimBenefit(store, "first", "trial")).decision, "grant");
  const second = await claimBenefit(store, "second", "trial");
  assert.equal(second.decision, "deny");
  assert.deepEqual(second.holders, ["first"]);
  assert.equal((await claimBenefit(store, "second", "referral")).decision, "grant"); // other benefit
  assert.equal(store.decisions.length, 3);
});

test("review-level link holds the benefit for review", async () => {
  const store = new MemoryStore();
  await store.addSignals("a", buildSignals(SECRET, { billing: { name: "José Pérez", postalCode: "11001" } }));
  await store.addSignals("b", buildSignals(SECRET, { billing: { name: "jose perez", postalCode: "11001" }, ip: "198.51.100.4" }));
  await store.addSignals("a", buildSignals(SECRET, { ip: "198.51.100.4" }));
  await store.recordBenefit("a", "free_credits");
  assert.equal((await checkBenefit(store, "b", "free_credits")).decision, "review"); // billing 40 + ip 10
});

test("concurrent claims by linked accounts: exactly one gets the benefit", async () => {
  for (let run = 0; run < 20; run++) {
    const store = await twoAccountsSameCard();
    const results = await Promise.all([claimBenefit(store, "first", "trial"), claimBenefit(store, "second", "trial")]);
    assert.equal(results.filter((r) => r.decision === "grant").length, 1);
    assert.equal((await store.grantsFor(["first", "second"], "trial")).length, 1);
  }
});

test("support false-positive override restores the benefit", async () => {
  const store = await twoAccountsSameCard();
  await claimBenefit(store, "first", "trial");
  store.markFalsePositive("second", "first");
  assert.equal((await claimBenefit(store, "second", "trial")).decision, "grant");
});

test("payment and identity adapters", () => {
  assert.equal(stripeSignals({ object: "payment_method", card: { fingerprint: "fp_9" } }).cardFingerprint, "fp_9");
  assert.equal(
    stripeSignals({ object: "payment_intent", latest_charge: { payment_method_details: { card: { fingerprint: "fp_8" } } } })
      .cardFingerprint,
    "fp_8",
  );
  assert.equal(partialCardSignals({ bin: "411111", last4: "1111" }).cardPartial, null);
  assert.deepEqual(oauthSignals("github", { id: 42, email: "x@y.z" }), { oauth: { provider: "github", id: 42 }, email: null });
  assert.throws(() => oauthSignals("google", { email: "x@y.z" }));
  assert.equal(clientIp({ "x-forwarded-for": "1.2.3.4" }, "10.0.0.1", "none"), "10.0.0.1");
  // client spoofs "6.6.6.6"; the proxy appends the real address last
  assert.equal(clientIp({ "x-forwarded-for": "6.6.6.6, 1.2.3.4" }, "10.0.0.1", "x-forwarded-for"), "1.2.3.4");
});
