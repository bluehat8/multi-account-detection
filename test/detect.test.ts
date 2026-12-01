// Run: node --test test/   (Node 23.6+ strips TS types natively; older: npx tsx --test test/)
import { test } from "node:test";
import assert from "node:assert/strict";
import { emailStem, normalizeDocument, normalizeEmail, normalizeIp, normalizePhone } from "../src/normalize.ts";
import { buildSignals } from "../src/signals.ts";
import { checkBenefit, claimBenefit, linkedAccounts, scoreLinks } from "../src/detect.ts";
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
  const device = "0b9a7c56-1f2e-4d3c-8b7a-6e5f4d3c2b1a";
  await store.addSignals("a", buildSignals(SECRET, { billing: { name: "José Pérez", postalCode: "11001" }, deviceId: device }));
  await store.addSignals("b", buildSignals(SECRET, { billing: { name: "perez jose", postalCode: "11001" }, deviceId: device }));
  await store.recordBenefit("a", "free_credits");
  assert.equal((await checkBenefit(store, "b", "free_credits")).decision, "review"); // 1 − 0.55·0.4 = 78%
});

test("noisy-OR: weak signals fade with crowding, strong ones don't", () => {
  const score = (kind: any, shareCount: number) =>
    scoreLinks([{ userId: "x", kind, valueHash: "h", shareCount }], { shareCap: { ip: 1000, device: 1000 } })[0].score;
  assert.equal(score("device", 2), 60);
  assert.equal(score("device", 5), 30); // 0.6 / √4
  assert.equal(score("card", 2), 95);
  assert.equal(score("card", 6), 95); // one card on 6 accounts is MORE suspicious, not less
  const many = scoreLinks(
    ["ip", "billing", "email_stem"].map((kind, i) => ({ userId: "x", kind: kind as any, valueHash: `h${i}`, shareCount: 2 })),
  )[0];
  assert.equal(many.score, 67); // 1 − .85·.55·.7: weak signals pile up to review, never to same_person
  assert.equal(many.verdict, "review");
});

test("near-duplicate emails link through the stem key", async () => {
  assert.equal(emailStem("Agustin.Amaya+x@gmail.com"), "agustin");
  assert.equal(emailStem("g.ab@x.com"), null);
  const store = new MemoryStore();
  const device = "11111111-2222-4333-8444-555555555555";
  await store.addSignals("a", buildSignals(SECRET, { email: "agustin.amaya@gmail.com", deviceId: device }));
  await store.addSignals("b", buildSignals(SECRET, { email: "agustin.catarsis@gmail.com", deviceId: device }));
  const [link] = await linkedAccounts(store, "a");
  assert.deepEqual(link.kinds, ["device", "email_stem"]);
  assert.equal(link.verdict, "review"); // 1 − .4·.7 = 72%
});

test("transitive same person: A~B by card, B~C by email ⇒ C denied when A holds the trial", async () => {
  const store = new MemoryStore();
  await store.addSignals("A", buildSignals(SECRET, { cardFingerprint: "fp_a" }));
  await store.addSignals("B", buildSignals(SECRET, { cardFingerprint: "fp_a", email: "b.person@gmail.com" }));
  await store.addSignals("C", buildSignals(SECRET, { email: "bperson+promo@gmail.com" }));
  await claimBenefit(store, "A", "trial");
  const c = await claimBenefit(store, "C", "trial");
  assert.equal(c.decision, "deny");
  assert.deepEqual(c.cluster.sort(), ["A", "B"]);
  assert.deepEqual(c.holders, ["A"]);
});

test("a shared phone alone is review, not same person (families share phones)", () => {
  const [l] = scoreLinks([{ userId: "x", kind: "phone", valueHash: "h", shareCount: 2 }]);
  assert.equal(l.verdict, "review");
});

test("signup burst on one device goes to review even without a holder", async () => {
  const store = new MemoryStore();
  const device = "99999999-2222-4333-8444-555555555555";
  for (const u of ["u1", "u2", "u3", "u4"]) await store.addSignals(u, buildSignals(SECRET, { deviceId: device }));
  const r = await claimBenefit(store, "u4", "trial");
  assert.equal(r.decision, "review");
  assert.deepEqual(r.bursts.map((b) => [b.kind, b.count]), [["device", 4]]);
  assert.equal((await claimBenefit(store, "u4", "trial", { velocity: [] })).decision, "grant");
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
