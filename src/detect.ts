// Scoring and the benefit gate: the only place that decides.
import type { SignalKind } from "./signals.ts";
import type { Match, SignalStore } from "./store.ts";

export const DEFAULT_WEIGHTS: Record<SignalKind, number> = {
  card: 100,
  oauth: 100,
  document: 100,
  phone: 80,
  card_partial: 70,
  device: 50,
  email: 50,
  billing: 40,
  ip: 10,
};

/** A value shared by more accounts than this is noise (office Wi-Fi, CGNAT, family card). */
export const DEFAULT_SHARE_CAP: Partial<Record<SignalKind, number>> = { ip: 20, device: 10, billing: 5 };

export interface DetectOptions {
  weights?: Partial<Record<SignalKind, number>>;
  shareCap?: Partial<Record<SignalKind, number>>;
  samePersonAt?: number; // default 100
  reviewAt?: number; // default 50
}

export interface Link {
  userId: string;
  score: number;
  kinds: SignalKind[];
  verdict: "same_person" | "review" | "none";
}

export function scoreLinks(matches: Match[], opts: DetectOptions = {}): Link[] {
  const weights = { ...DEFAULT_WEIGHTS, ...opts.weights };
  const cap = { ...DEFAULT_SHARE_CAP, ...opts.shareCap };
  const same = opts.samePersonAt ?? 100;
  const review = opts.reviewAt ?? 50;

  const kindsByUser = new Map<string, Set<SignalKind>>();
  for (const m of matches) {
    const limit = cap[m.kind];
    if (limit !== undefined && m.shareCount > limit) continue;
    if (!kindsByUser.has(m.userId)) kindsByUser.set(m.userId, new Set());
    kindsByUser.get(m.userId)!.add(m.kind);
  }

  return [...kindsByUser]
    .map(([userId, set]) => {
      const kinds = [...set].sort();
      const score = kinds.reduce((s, k) => s + (weights[k] ?? 0), 0);
      const verdict: Link["verdict"] = score >= same ? "same_person" : score >= review ? "review" : "none";
      return { userId, score, kinds, verdict };
    })
    .sort((a, b) => b.score - a.score);
}

export interface BenefitDecision {
  decision: "grant" | "deny" | "review";
  links: Link[]; // linked accounts considered (false positives removed)
  holders: string[]; // linked accounts that already received this benefit
}

/** Who is linked to this user, after support-cleared false positives. */
export async function linkedAccounts(store: SignalStore, userId: string, opts: DetectOptions = {}): Promise<Link[]> {
  const caps = { ...DEFAULT_SHARE_CAP, ...opts.shareCap };
  const [matches, cleared] = await Promise.all([store.findMatches(userId, caps), store.falsePositives(userId)]);
  return scoreLinks(matches, opts).filter((l) => !cleared.has(l.userId));
}

function decide(links: Link[], held: Set<string>): BenefitDecision["decision"] {
  if (links.some((l) => l.verdict === "same_person" && held.has(l.userId))) return "deny";
  if (links.some((l) => held.has(l.userId))) return "review";
  return "grant";
}

/**
 * Gate a free/subsidized benefit (trial, free credits, referral bonus, intro price).
 * The first account keeps it; a later same-person account is denied; a likely one goes to review.
 * Never use this to block login or paid usage.
 */
export async function checkBenefit(
  store: SignalStore,
  userId: string,
  benefit: string,
  opts: DetectOptions = {},
): Promise<BenefitDecision> {
  const links = (await linkedAccounts(store, userId, opts)).filter((l) => l.verdict !== "none");
  const holders = links.length ? (await store.grantsFor(links.map((l) => l.userId), benefit)).map((g) => g.userId) : [];
  const decision = decide(links, new Set(holders));
  await store.logDecision({ userId, benefit, decision, score: links[0]?.score ?? 0, links });
  return { decision, links, holders };
}

/**
 * checkBenefit + record the grant when allowed, safe against concurrent claims without transactions:
 * record first, then re-check; among linked accounts the earliest grant (ties: lowest user id) keeps it,
 * later ones are revoked. Each claim's insert precedes its own re-check, so the later claimer always sees the other.
 */
export async function claimBenefit(
  store: SignalStore,
  userId: string,
  benefit: string,
  opts: DetectOptions = {},
): Promise<BenefitDecision> {
  const pre = await checkBenefit(store, userId, benefit, opts);
  if (pre.decision !== "grant") return pre;
  await store.recordBenefit(userId, benefit);

  const grants = await store.grantsFor([userId, ...pre.links.map((l) => l.userId)], benefit);
  const mine = grants.find((g) => g.userId === userId);
  if (!mine) throw new Error("benefit grant was not recorded");
  const earlier = grants
    .filter((g) => g.userId !== userId)
    .filter((g) => g.grantedAt < mine.grantedAt || (g.grantedAt === mine.grantedAt && g.userId < userId))
    .map((g) => g.userId);
  const decision = decide(pre.links, new Set(earlier));
  if (decision === "grant") return pre;

  await store.revokeBenefit(userId, benefit);
  await store.logDecision({ userId, benefit, decision, score: pre.links[0]?.score ?? 0, links: pre.links });
  return { decision, links: pre.links, holders: earlier };
}
