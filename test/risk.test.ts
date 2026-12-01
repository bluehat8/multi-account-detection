// Phase 2: risk lists (parsing, assessment, gate) in memory and on Postgres (PGlite). No network.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PGlite } from "@electric-sql/pglite";
import { parseEntry, parseList, refreshLists, type ListSource } from "../src/lists.ts";
import { assessSignup, domainSuffixes } from "../src/risk.ts";
import { MemoryStore, PgStore } from "../src/store.ts";
import { buildSignals } from "../src/signals.ts";
import { claimBenefit } from "../src/detect.ts";

const SECRET = "test-secret-test-secret-test-secret!";

test("parseEntry accepts only well-formed domains, IPs and sane CIDRs", () => {
  assert.equal(parseEntry(" Mailinator.COM ", "domain"), "mailinator.com");
  assert.equal(parseEntry("not a domain", "domain"), null);
  assert.equal(parseEntry("<script>.com", "domain"), null);
  assert.equal(parseEntry("171.25.193.25", "tor"), "171.25.193.25");
  assert.equal(parseEntry("2.26.8.0/22", "vpn"), "2.26.8.0/22");
  assert.equal(parseEntry("2001:310::/32", "datacenter"), "2001:310::/32");
  assert.equal(parseEntry("0.0.0.0/0", "vpn"), null); // would flag the whole internet
  assert.equal(parseEntry("1.2.3.4/33", "vpn"), null);
  assert.equal(parseEntry("999.1.1.1", "tor"), null);
  assert.deepEqual(parseList("# comment\n\na.com\na.com\nbad entry\n", "domain"), { entries: ["a.com"], invalid: 1 });
});

test("assessSignup flags disposable emails and drops shared-infrastructure IPs from linking", async () => {
  assert.deepEqual(domainSuffixes("x.y.mailinator.com"), ["x.y.mailinator.com", "y.mailinator.com", "mailinator.com"]);
  const store = new MemoryStore();
  store.disposable.add("mailinator.com");
  store.addRiskNetwork("tor", "171.25.193.25");
  store.addRiskNetwork("datacenter", "2001:310::/32");
  assert.deepEqual(await assessSignup(store, { email: "a@sub.mailinator.com", ip: "203.0.113.5" }), {
    flags: ["disposable_email"],
    linkIp: "203.0.113.5",
  });
  assert.deepEqual(await assessSignup(store, { ip: "171.25.193.25" }), { flags: ["tor_ip"], linkIp: null });
  assert.deepEqual(await assessSignup(store, { ip: "2001:310::9" }), { flags: ["datacenter_ip"], linkIp: null });
  assert.deepEqual(await assessSignup(store, { ip: "not-an-ip, 1.2.3.4" }), { flags: [], linkIp: null });
  store.disposable.add("outlook.com"); // a bad upstream entry
  assert.deepEqual((await assessSignup(store, { email: "someone@outlook.com" })).flags, []);
});

test("disposable email sends the claim to review; datacenter IP alone does not", async () => {
  const store = new MemoryStore();
  await store.addFlags("u1", ["disposable_email"]);
  await store.addFlags("u2", ["datacenter_ip"]);
  const r1 = await claimBenefit(store, "u1", "trial");
  assert.equal(r1.decision, "review");
  assert.deepEqual(r1.flags, ["disposable_email"]);
  assert.equal((await claimBenefit(store, "u2", "trial")).decision, "grant");
  assert.equal((await claimBenefit(store, "u1", "trial", { reviewFlags: [] })).decision, "grant");
});

const fakeFetch = (bodies: Record<string, string | number>) =>
  (async (url: string | URL | Request) => {
    const b = bodies[String(url)];
    return typeof b === "number" ? new Response("", { status: b }) : new Response(b ?? "", { status: 200 });
  }) as typeof fetch;

test("refreshLists loads valid lists, skips bad ones and keeps their old rows", async () => {
  const db = new PGlite();
  await db.exec(readFileSync(new URL("../sql/001_multi_account.sql", import.meta.url), "utf8"));
  const query = (t: string, p: unknown[]) => db.query(t, p as any[]);
  const store = new PgStore(query);
  const src = (name: string, target: ListSource["target"], minEntries = 2): ListSource => ({
    name,
    url: `https://example.test/${name}`,
    target,
    minEntries,
    maxBytes: 10_000,
  });
  const sources = [src("dom", "domain"), src("tor", "tor"), src("dc", "datacenter")];

  let res = await refreshLists(query, {
    sources,
    fetchFn: fakeFetch({
      "https://example.test/dom": "mailinator.com\nyopmail.com\n",
      "https://example.test/tor": "171.25.193.25\n80.67.167.81\n",
      "https://example.test/dc": "1.12.0.0/14\n2001:310::/32\n",
    }),
  });
  assert.deepEqual(res.map((r) => r.status), ["loaded", "loaded", "loaded"]);
  assert.equal(await store.ipKind("1.13.5.5"), "datacenter");
  assert.equal(await store.ipKind("2001:310::1"), "datacenter");
  assert.equal(await store.ipKind("171.25.193.25"), "tor");
  assert.equal(await store.ipKind("8.8.8.8"), null);
  assert.equal(await store.isDisposableDomain("a.mailinator.com"), true);

  // second run: domains shrink (yopmail removed), tor fails (500), datacenter garbled
  res = await refreshLists(query, {
    sources,
    fetchFn: fakeFetch({
      "https://example.test/dom": "mailinator.com\nguerrillamail.com\n",
      "https://example.test/tor": 500,
      "https://example.test/dc": "garbage\nmore garbage\n1.12.0.0/14\n",
    }),
  });
  assert.deepEqual(res.map((r) => r.status), ["loaded", "skipped", "skipped"]);
  assert.equal(await store.isDisposableDomain("yopmail.com"), false);
  assert.equal(await store.isDisposableDomain("guerrillamail.com"), true);
  assert.equal(await store.ipKind("171.25.193.25"), "tor"); // kept from the first run
  assert.equal(await store.ipKind("2001:310::1"), "datacenter"); // kept

  // end to end on Postgres: tor signup → no IP link, flagged, claim reviewed
  const { flags, linkIp } = await assessSignup(store, { ip: "171.25.193.25" });
  await store.addFlags("u9", flags);
  await store.addSignals("u9", buildSignals(SECRET, { ip: linkIp }));
  assert.equal((await claimBenefit(store, "u9", "trial")).decision, "review");
});
