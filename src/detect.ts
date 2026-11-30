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
  const [matches, cleared] = await Promise.all([store.findMatches(userId), store.falsePositives(userId)]);
  return scoreLinks(matches, opts).filter((l) => !cleared.has(l.userId));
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
  const holders = links.length ? await store.usersWithBenefit(links.map((l) => l.userId), benefit) : [];
  const held = new Set(holders);
  const decision = links.some((l) => l.verdict === "same_person" && held.has(l.userId))
    ? "deny"
    : links.some((l) => held.has(l.userId))
      ? "review"
      : "grant";
  await store.logDecision({ userId, benefit, decision, score: links[0]?.score ?? 0, links });
  return { decision, links, holders };
}

/**
 * checkBenefit + record the grant when allowed.
 * shortcut: check and record are not one transaction; two linked accounts claiming in the same
 * instant can both win. Wrap in a DB transaction with an advisory lock if that matters.
 */
export async function claimBenefit(store: SignalStore, userId: string, benefit: string, opts: DetectOptions = {}) {
  const result = await checkBenefit(store, userId, benefit, opts);
  if (result.decision === "grant") await store.recordBenefit(userId, benefit);
  return result;
}
