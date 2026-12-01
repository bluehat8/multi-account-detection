// Phase 3: banned ties, held rewards, bot gate, cohort sweep, calibration.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PGlite } from "@electric-sql/pglite";
import { buildSignals } from "../src/signals.ts";
import { claimBenefit, releaseDueBenefits } from "../src/detect.ts";
import { MemoryStore, PgStore } from "../src/store.ts";
import { checkSignupForm, issueFormToken } from "../src/botgate.ts";
import { calibrate, sweep, sweepToMarkdown } from "../src/sweep.ts";

const SECRET = "test-secret-test-secret-test-secret!";
const DAY = 86_400;

async function pg() {
  const db = new PGlite();
  await db.exec(readFileSync(new URL("../sql/001_multi_account.sql", import.meta.url), "utf8"));
  return { db, store: new PgStore((t, p) => db.query(t, p as any[])) };
}

test("a banned account in the cluster denies; a review-level tie to it reviews", async () => {
  const store = new MemoryStore();
  await store.addSignals("banned1", buildSignals(SECRET, { cardFingerprint: "fp_x", deviceId: "aaaaaaaa-1111-4111-8111-111111111111" }));
  await store.addFlags("banned1", ["banned"]);
  await store.addSignals("new1", buildSignals(SECRET, { cardFingerprint: "fp_x" }));
  await store.addSignals("new2", buildSignals(SECRET, { deviceId: "aaaaaaaa-1111-4111-8111-111111111111" }));
  const r1 = await claimBenefit(store, "new1", "trial");
  assert.equal(r1.decision, "deny");
  assert.deepEqual(r1.banned, ["banned1"]);
  assert.equal((await claimBenefit(store, "new2", "trial")).decision, "review"); // device only: 60%
});

test("held rewards: taken immediately, released only after the window and a clean re-check", async () => {
  const store = new MemoryStore();
  await store.addSignals("ref1", buildSignals(SECRET, { cardFingerprint: "fp_r" }));
  const r = await claimBenefit(store, "ref1", "referral_reward", { holdSeconds: 30 * DAY });
  assert.equal(r.decision, "grant");
  assert.ok(r.releaseAt && r.releaseAt.getTime() > Date.now());

  await store.addSignals("ref2", buildSignals(SECRET, { cardFingerprint: "fp_r" }));
  assert.equal((await claimBenefit(store, "ref2", "referral_reward", { holdSeconds: 30 * DAY })).decision, "deny");

  assert.deepEqual(await releaseDueBenefits(store, "referral_reward"), { released: [], revoked: [], review: [] });
  const later = new Date(Date.now() + 31 * DAY * 1000);
  assert.deepEqual(await releaseDueBenefits(store, "referral_reward", {}, later), {
    released: ["ref1"],
    revoked: [],
    review: [],
  });
});

test("a held reward is revoked at release when the account got tied to a banned one", async () => {
  const store = new MemoryStore();
  await store.addSignals("r1", buildSignals(SECRET, { cardFingerprint: "fp_1" }));
  await claimBenefit(store, "r1", "referral_reward", { holdSeconds: DAY });
  await store.addSignals("old", buildSignals(SECRET, { cardFingerprint: "fp_1" }));
  await store.addFlags("old", ["banned"]);
  const later = new Date(Date.now() + 2 * DAY * 1000);
  assert.deepEqual(await releaseDueBenefits(store, "referral_reward", {}, later), {
    released: [],
    revoked: ["r1"],
    review: [],
  });
  assert.deepEqual(await store.grantsFor(["r1"], "referral_reward"), []);
});

test("held rewards on Postgres: release is the only allowed update", async () => {
  const { db, store } = await pg();
  await store.addSignals("p1", buildSignals(SECRET, { cardFingerprint: "fp_p" }));
  await claimBenefit(store, "p1", "referral_reward", { holdSeconds: 1 });
  const later = new Date(Date.now() + 5_000);
  assert.deepEqual((await releaseDueBenefits(store, "referral_reward", {}, later)).released, ["p1"]);
  const row = (await db.query<{ release_at: Date | null }>(`select release_at from benefit_grants`)).rows[0]!;
  assert.equal(row.release_at, null);
  await assert.rejects(db.query(`update benefit_grants set release_at = now()`), /permanent/);
  await assert.rejects(db.query(`update benefit_grants set benefit = 'x'`), /permanent/);
});

test("bot gate: token, fill time, expiry, tampering, honeypot", () => {
  const t0 = 1_700_000_000_000;
  const token = issueFormToken(SECRET, t0);
  assert.deepEqual(checkSignupForm(SECRET, { token }, { now: t0 + 10_000 }), { ok: true });
  assert.equal(checkSignupForm(SECRET, { token }, { now: t0 + 500 }).reason, "too_fast");
  assert.equal(checkSignupForm(SECRET, { token }, { now: t0 + 3 * 3_600_000 }).reason, "expired");
  assert.equal(checkSignupForm(SECRET, { token: token.replace(/^\d+/, String(t0 - 60_000)) }, { now: t0 + 10_000 }).reason, "bad_token");
  assert.equal(checkSignupForm("another-secret-another-secret-123", { token }, { now: t0 + 10_000 }).reason, "bad_token");
  assert.equal(checkSignupForm(SECRET, { token: null }).reason, "bad_token");
  assert.equal(checkSignupForm(SECRET, { token, honeypot: "http://spam" }, { now: t0 + 10_000 }).reason, "honeypot");
});

test("cohort sweep groups strong ties transitively and reports hot values", async () => {
  const { db, store } = await pg();
  await store.addSignals("A", buildSignals(SECRET, { cardFingerprint: "fp_a" }));
  await store.addSignals("B", buildSignals(SECRET, { cardFingerprint: "fp_a", email: "b.person@gmail.com" }));
  await store.addSignals("C", buildSignals(SECRET, { email: "bperson+x@gmail.com" }));
  await store.addSignals("D", buildSignals(SECRET, { email: "someone.else@gmail.com" }));
  for (const u of ["h1", "h2", "h3", "h4"]) await store.addSignals(u, buildSignals(SECRET, { phone: "+50500000000" }));
  await store.recordBenefit("A", "trial");
  await store.addFlags("C", ["banned"]);

  const report = await sweep((t, p) => db.query(t, p as any[]), new Date(Date.now() - 3_600_000), { maxShare: 3 });
  assert.equal(report.clusters.length, 1);
  const [c] = report.clusters;
  assert.deepEqual(c.members, ["A", "B", "C"]);
  assert.deepEqual(c.kinds, ["card", "email"]);
  assert.deepEqual(c.benefits, { trial: ["A"] });
  assert.deepEqual(c.banned, ["C"]);
  assert.deepEqual(report.hotValues, [{ kind: "phone", accounts: 4 }]);
  assert.match(sweepToMarkdown(report), /\| 3 \| A, B, C \| card, email \|/);
});

test("calibration moves confidences toward support verdicts, gently with few samples", () => {
  const ex = [
    ...Array(30).fill({ kinds: ["device"], samePerson: false }),
    ...Array(10).fill({ kinds: ["device"], samePerson: true }),
    { kinds: ["card"], samePerson: true },
  ];
  const rows = Object.fromEntries(calibrate(ex as any).map((r) => [r.kind, r]));
  assert.equal(rows.device.samples, 40);
  assert.equal(rows.device.suggested, 0.32); // (10 + 10·0.6) / 50
  assert.equal(rows.card.suggested, 0.95); // (1 + 9.5) / 11 ≈ 0.95
  assert.equal(rows.ip.samples, 0);
  assert.equal(rows.ip.suggested, rows.ip.current);
});
