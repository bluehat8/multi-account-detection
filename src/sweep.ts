// Batch jobs over the whole account base (Postgres): a cohort sweep that groups recent accounts into
// same-person clusters for the review queue, and confidence calibration from support verdicts.
import { DEFAULT_CONFIDENCE, STRONG_KINDS } from "./detect.ts";
import type { SignalKind } from "./signals.ts";
import type { Query } from "./store.ts";

export interface SweepCluster {
  members: string[]; // sorted
  kinds: SignalKind[]; // strong kinds that tie them
  newMembers: string[]; // first seen inside the window
  benefits: Record<string, string[]>; // benefit -> members holding it
  banned: string[];
}

export interface SweepReport {
  version: 1;
  generatedAt: string;
  since: string;
  maxShare: number;
  clusters: SweepCluster[]; // largest first
  hotValues: { kind: SignalKind; accounts: number }[]; // strong values on more than maxShare accounts: inspect by hand
}

/**
 * Group accounts tied by strong signals where at least one account presented the value since `since`.
 * Union-find over shared values; values held by more than maxShare accounts are reported, not expanded.
 */
export async function sweep(query: Query, since: Date, { maxShare = 50 } = {}): Promise<SweepReport> {
  const strong = [...STRONG_KINDS];
  const { rows: memberRows } = await query(
    `with vals as (
       select kind, value_hash from account_signals
        where kind = any($1)
        group by kind, value_hash
       having count(*) between 2 and $3 and max(created_at) >= $2
     )
     select s.user_id, s.kind, s.value_hash, s.created_at >= $2 as is_new
       from account_signals s join vals using (kind, value_hash)`,
    [strong, since, maxShare],
  );
  const { rows: hotRows } = await query(
    `select kind, count(*)::int as accounts from account_signals
      where kind = any($1) group by kind, value_hash
     having count(*) > $2 and max(created_at) >= $3
      order by accounts desc limit 100`,
    [strong, maxShare, since],
  );

  const parent = new Map<string, string>();
  const find = (u: string): string => {
    let r = u;
    while (parent.get(r) !== r) r = parent.get(r)!;
    parent.set(u, r);
    return r;
  };
  const union = (a: string, b: string) => parent.set(find(a), find(b));
  const firstOfValue = new Map<string, string>();
  const kindsOf = new Map<string, Set<SignalKind>>();
  const isNew = new Set<string>();
  for (const r of memberRows) {
    const u = String(r.user_id);
    if (!parent.has(u)) parent.set(u, u);
    if (r.is_new) isNew.add(u);
    const key = `${r.kind}:${r.value_hash}`;
    const first = firstOfValue.get(key);
    if (first) union(first, u);
    else firstOfValue.set(key, u);
    if (!kindsOf.has(u)) kindsOf.set(u, new Set());
    kindsOf.get(u)!.add(r.kind);
  }

  const groups = new Map<string, string[]>();
  for (const u of parent.keys()) {
    const root = find(u);
    if (!groups.has(root)) groups.set(root, []);
    groups.get(root)!.push(u);
  }
  const all = [...parent.keys()];
  const [{ rows: grantRows }, { rows: bannedRows }] = await Promise.all([
    query(`select user_id, benefit from benefit_grants where user_id = any($1)`, [all]),
    query(`select user_id from account_risk_flags where flag = 'banned' and user_id = any($1)`, [all]),
  ]);
  const banned = new Set(bannedRows.map((r) => String(r.user_id)));

  const clusters = [...groups.values()]
    .filter((m) => m.length > 1)
    .map((members): SweepCluster => {
      const set = new Set(members);
      const benefits: Record<string, string[]> = {};
      for (const g of grantRows) if (set.has(String(g.user_id))) (benefits[g.benefit] ??= []).push(String(g.user_id));
      return {
        members: members.sort(),
        kinds: [...new Set(members.flatMap((u) => [...kindsOf.get(u)!]))].sort(),
        newMembers: members.filter((u) => isNew.has(u)).sort(),
        benefits,
        banned: members.filter((u) => banned.has(u)).sort(),
      };
    })
    .sort((a, b) => b.members.length - a.members.length);

  return {
    version: 1,
    generatedAt: new Date().toISOString(),
    since: since.toISOString(),
    maxShare,
    clusters,
    hotValues: hotRows.map((r) => ({ kind: r.kind, accounts: Number(r.accounts) })),
  };
}

/** Markdown for the support queue / a weekly email. */
export function sweepToMarkdown(r: SweepReport): string {
  const lines = [
    `# Multi-account sweep since ${r.since.slice(0, 10)}`,
    "",
    `${r.clusters.length} clusters, ${r.hotValues.length} hot values (> ${r.maxShare} accounts).`,
    "",
    "| Size | Members | Tied by | New | Benefits held | Banned |",
    "|---|---|---|---|---|---|",
    ...r.clusters.map(
      (c) =>
        `| ${c.members.length} | ${c.members.join(", ")} | ${c.kinds.join(", ")} | ${c.newMembers.length} | ${
          Object.entries(c.benefits).map(([b, u]) => `${b}: ${u.length}`).join("; ") || "-"
        } | ${c.banned.length || "-"} |`,
    ),
  ];
  return lines.join("\n");
}

export interface CalibrationRow {
  kind: SignalKind;
  current: number;
  suggested: number;
  samples: number; // support-reviewed pairs sharing this kind
}

/**
 * Suggest per-kind confidences from support verdicts (account_link_overrides: confirmed / false_positive).
 * Smoothed precision: (confirmed + k·current) / (samples + k). Pairs share several kinds, so treat the result
 * as a direction to tune, not truth; with few samples it stays near the current value. Review before applying.
 */
export function calibrate(
  examples: { kinds: SignalKind[]; samePerson: boolean }[],
  current: Record<SignalKind, number> = DEFAULT_CONFIDENCE,
  k = 10,
): CalibrationRow[] {
  return (Object.keys(current) as SignalKind[]).map((kind) => {
    const hits = examples.filter((e) => e.kinds.includes(kind));
    const confirmed = hits.filter((e) => e.samePerson).length;
    const suggested = (confirmed + k * current[kind]) / (hits.length + k);
    return { kind, current: current[kind], suggested: Math.round(suggested * 100) / 100, samples: hits.length };
  });
}

/** Reviewed pairs with the kinds they share, straight from the database. */
export async function calibrationExamples(query: Query) {
  const { rows } = await query(
    `select o.verdict, array_agg(distinct a.kind) as kinds
       from account_link_overrides o
       join account_signals a on a.user_id = o.user_a
       join account_signals b on b.user_id = o.user_b and b.kind = a.kind and b.value_hash = a.value_hash
      group by o.user_a, o.user_b, o.verdict`,
    [],
  );
  return rows.map((r) => ({ kinds: r.kinds as SignalKind[], samePerson: r.verdict === "confirmed" }));
}
