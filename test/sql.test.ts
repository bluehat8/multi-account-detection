// Runs sql/001 on an in-process Postgres (PGlite, dev dependency) with dummy data.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PGlite } from "@electric-sql/pglite";
import { PgStore } from "../src/store.ts";
import { buildSignals } from "../src/signals.ts";
import { claimBenefit } from "../src/detect.ts";

const SQL = readFileSync(new URL("../sql/001_multi_account.sql", import.meta.url), "utf8");
const SECRET = "test-secret-test-secret-test-secret!";

async function fresh(supabaseRoles = false) {
  const db = new PGlite();
  if (supabaseRoles) {
    // Supabase-style defaults: client roles get everything created in public
    await db.exec(`create role anon nologin; create role authenticated nologin;
      alter default privileges in schema public grant all on tables to anon, authenticated;
      alter default privileges in schema public grant all on sequences to anon, authenticated;
      alter default privileges in schema public grant execute on functions to anon, authenticated;`);
  }
  await db.exec(SQL);
  return { db, store: new PgStore((t, p) => db.query(t, p as any[])) };
}

test("client roles can't read, forge overrides or delete grants", async () => {
  const { db } = await fresh(true);
  await db.exec(`insert into benefit_grants (user_id, benefit) values ('victim', 'trial')`);
  await db.exec(`set role authenticated`);
  for (const q of [
    `select * from account_link_decisions`,
    `insert into account_link_overrides (user_a, user_b, verdict, decided_by) values ('a', 'b', 'false_positive', 'me')`,
    `delete from benefit_grants where user_id = 'victim'`,
    `select * from find_signal_matches('victim')`,
  ]) {
    await assert.rejects(db.query(q), /permission denied/, q);
  }
  await db.exec(`reset role`);
  assert.equal((await db.query<{ n: number }>(`select count(*)::int as n from benefit_grants`)).rows[0]!.n, 1);
});

test("hot shared value costs bounded work", async () => {
  const { store } = await fresh();
  const ip = buildSignals(SECRET, { ip: "203.0.113.9" });
  for (let i = 0; i < 300; i++) await store.addSignals(`u${i}`, ip);
  assert.equal((await store.findMatches("u0", { ip: 20 })).length, 0);
  assert.equal((await store.findMatches("u0", { ip: 500 })).length, 299);
});

test("concurrent linked claims on Postgres: exactly one grant survives", async () => {
  const { db, store } = await fresh();
  const card = buildSignals(SECRET, { cardFingerprint: "fp" });
  await store.addSignals("a", card);
  await store.addSignals("b", card);
  const results = await Promise.all([claimBenefit(store, "a", "trial"), claimBenefit(store, "b", "trial")]);
  assert.equal(results.filter((r) => r.decision === "grant").length, 1);
  assert.equal((await db.query<{ n: number }>(`select count(*)::int as n from benefit_grants`)).rows[0]!.n, 1);
  await assert.rejects(db.query(`update benefit_grants set benefit = 'x'`), /permanent/);
});

test("Phase 1 on Postgres: velocity window, email stem, transitive cluster", async () => {
  const { db, store } = await fresh();
  const device = "99999999-2222-4333-8444-555555555555";
  for (const u of ["u1", "u2", "u3", "u4"]) await store.addSignals(u, buildSignals(SECRET, { deviceId: device }));
  await db.exec(`update account_signals set created_at = now() - interval '2 days' where user_id = 'u1'`);
  const v = await store.velocity("u4", [{ kind: "device", windowSeconds: 86_400, max: 3 }]);
  assert.deepEqual(v, [{ kind: "device", count: 3 }]); // u1 is outside the 24h window

  await store.addSignals("A", buildSignals(SECRET, { cardFingerprint: "fp_a" }));
  await store.addSignals("B", buildSignals(SECRET, { cardFingerprint: "fp_a", email: "b.person@gmail.com" }));
  await store.addSignals("C", buildSignals(SECRET, { email: "bperson+promo@gmail.com" }));
  await claimBenefit(store, "A", "trial");
  assert.equal((await claimBenefit(store, "C", "trial")).decision, "deny");
});
