// Scoring and the benefit gate: the only place that decides.
import type { SignalKind } from "./signals.ts";
import type { Grant, Match, ShareCaps, SignalStore, VelocityRule } from "./store.ts";
import { DEFAULT_REVIEW_FLAGS } from "./risk.ts";

/**
 * Probability that two accounts sharing ONE value of this kind (and only those two) are the same person.
 * Combined per pair with noisy-OR: P = 1 − Π(1 − pᵢ). Many weak signals never add up to certainty
 * the way additive points did, and one strong signal is enough on its own.
 */
export const DEFAULT_CONFIDENCE: Record<SignalKind, number> = {
  oauth: 0.97,
  card: 0.95,
  document: 0.95,
  email: 0.9, // normalized match = same mailbox (dots/+tags)
  phone: 0.85,
  card_partial: 0.8,
  device: 0.6,
  billing: 0.45,
  email_stem: 0.3, // near-duplicate email (agustin.amaya / agustin.catarsis)
  ip: 0.15,
};

/** Kinds that identify a person. Crowding them is MORE suspicious (one card on 5 accounts), so they don't fade. */
export const STRONG_KINDS: ReadonlySet<SignalKind> = new Set(["oauth", "card", "document", "email", "phone", "card_partial"]);

/** Hard cost/noise caps: a value held by more accounts than this is skipped (office Wi-Fi, CGNAT, common names). */
export const DEFAULT_SHARE_CAP: ShareCaps = { ip: 20, device: 10, billing: 5, email_stem: 50 };

/** Bursts: more than `max` accounts first seen with the same value inside the window → review, never auto-grant. */
export const DEFAULT_VELOCITY: VelocityRule[] = [
  { kind: "device", windowSeconds: 86_400, max: 3 },
  { kind: "ip", windowSeconds: 3_600, max: 10 },
  { kind: "card", windowSeconds: 7 * 86_400, max: 3 },
  { kind: "card_partial", windowSeconds: 7 * 86_400, max: 3 },
];

export interface DetectOptions {
  confidence?: Partial<Record<SignalKind, number>>;
  shareCap?: ShareCaps;
  samePersonAt?: number; // percent, default 90
  reviewAt?: number; // percent, default 60
  velocity?: VelocityRule[]; // [] disables
  maxClusterSize?: number; // default 25
  reviewFlags?: string[]; // account flags that send a claim to review; default DEFAULT_REVIEW_FLAGS
}

export interface Link {
  userId: string;
  score: number; // 0–100, noisy-OR probability
  kinds: SignalKind[];
  verdict: "same_person" | "review" | "none";
}

/** Weak signals fade with crowding: shared by n accounts → p / √(n−1). */
function matchConfidence(m: Match, base: number): number {
  return STRONG_KINDS.has(m.kind) ? base : base / Math.sqrt(Math.max(1, m.shareCount - 1));
}

export function scoreLinks(matches: Match[], opts: DetectOptions = {}): Link[] {
  const conf = { ...DEFAULT_CONFIDENCE, ...opts.confidence };
  const cap = { ...DEFAULT_SHARE_CAP, ...opts.shareCap };
  const same = opts.samePersonAt ?? 90;
  const review = opts.reviewAt ?? 60;

  const byUser = new Map<string, { miss: number; kinds: Set<SignalKind>; seen: Set<string> }>();
  for (const m of matches) {
    const limit = cap[m.kind];
    if (limit !== undefined && m.shareCount > limit) continue;
    let u = byUser.get(m.userId);
    if (!u) byUser.set(m.userId, (u = { miss: 1, kinds: new Set(), seen: new Set() }));
    const key = `${m.kind}:${m.valueHash}`;
    if (u.seen.has(key)) continue;
    u.seen.add(key);
    u.kinds.add(m.kind);
    u.miss *= 1 - matchConfidence(m, conf[m.kind] ?? 0);
  }

  return [...byUser]
    .map(([userId, u]) => {
      const score = Math.round((1 - u.miss) * 100);
      const verdict: Link["verdict"] = score >= same ? "same_person" : score >= review ? "review" : "none";
      return { userId, score, kinds: [...u.kinds].sort(), verdict };
    })
    .sort((a, b) => b.score - a.score);
}

/** Who is linked to this user, after support-cleared false positives. */
export async function linkedAccounts(store: SignalStore, userId: string, opts: DetectOptions = {}): Promise<Link[]> {
  const caps = { ...DEFAULT_SHARE_CAP, ...opts.shareCap };
  const [matches, cleared] = await Promise.all([store.findMatches(userId, caps), store.falsePositives(userId)]);
  return scoreLinks(matches, opts).filter((l) => !cleared.has(l.userId));
}

/**
 * Everyone transitively "same person" with this user (A~B by card, B~C by phone ⇒ A~C), excluding the user.
 * Only same_person links backed by a strong kind are followed, so shared IPs/devices can't snowball one giant group.
 * Bounded by maxClusterSize (one store query per member visited).
 */
export async function samePersonCluster(store: SignalStore, userId: string, opts: DetectOptions = {}): Promise<string[]> {
  const max = opts.maxClusterSize ?? 25;
  const seen = new Set([userId]);
  const queue = [userId];
  while (queue.length && seen.size <= max) {
    const current = queue.shift()!;
    for (const l of await linkedAccounts(store, current, opts)) {
      const strong = l.verdict === "same_person" && l.kinds.some((k) => STRONG_KINDS.has(k));
      if (strong && !seen.has(l.userId) && seen.size <= max) {
        seen.add(l.userId);
        queue.push(l.userId);
      }
    }
  }
  seen.delete(userId);
  return [...seen];
}

export interface Burst {
  kind: SignalKind;
  count: number;
  max: number;
  windowSeconds: number;
}


export interface BenefitDecision {
  decision: "grant" | "deny" | "review";
  links: Link[]; // direct links at review level or above (false positives removed)
  cluster: string[]; // transitive same-person accounts
  holders: string[]; // linked/cluster accounts that already received this benefit (earlier ones, after a claim)
  banned: string[]; // linked/cluster accounts flagged "banned"
  bursts: Burst[]; // velocity rules exceeded
  flags: string[]; // this account's risk flags that triggered review (disposable_email, tor_ip...)
  releaseAt?: Date; // set when the grant is held (claimBenefit with holdSeconds)
}

interface Context extends Omit<BenefitDecision, "decision" | "holders"> {
  grants: Grant[]; // this account's and its linked/cluster accounts' grants of the benefit
}

function decide(c: Context, held: Set<string>): BenefitDecision["decision"] {
  const cluster = new Set(c.cluster);
  const strong = (u: string) => cluster.has(u) || c.links.some((l) => l.userId === u && l.verdict === "same_person");
  if ([...held, ...c.banned].some(strong)) return "deny";
  if ([...held, ...c.banned].length) return "review"; // only review-level links remain
  return c.bursts.length || c.flags.length ? "review" : "grant";
}

async function bursts(store: SignalStore, userId: string, rules: VelocityRule[]): Promise<Burst[]> {
  if (!rules.length) return [];
  const counts = await store.velocity(userId, rules);
  return rules.flatMap((r) => {
    const count = counts.filter((c) => c.kind === r.kind).reduce((m, c) => Math.max(m, c.count), 0);
    return count > r.max ? [{ kind: r.kind, count, max: r.max, windowSeconds: r.windowSeconds }] : [];
  });
}

async function gather(store: SignalStore, userId: string, benefit: string, opts: DetectOptions): Promise<Context> {
  const reviewFlags = new Set<string>(opts.reviewFlags ?? DEFAULT_REVIEW_FLAGS);
  const [direct, cluster, burst, accountFlags] = await Promise.all([
    linkedAccounts(store, userId, opts),
    samePersonCluster(store, userId, opts),
    bursts(store, userId, opts.velocity ?? DEFAULT_VELOCITY),
    store.flags(userId),
  ]);
  const links = direct.filter((l) => l.verdict !== "none");
  const others = [...new Set([...links.map((l) => l.userId), ...cluster])];
  const [grants, banned] = await Promise.all([
    store.grantsFor([userId, ...others], benefit),
    store.usersWithFlag(others, "banned"),
  ]);
  return { links, cluster, bursts: burst, flags: accountFlags.filter((f) => reviewFlags.has(f)), banned, grants };
}

/** Grants of linked accounts made before this account's own grant (ties: lower user id wins). */
function earlierThanMine(c: Context, userId: string): string[] {
  const mine = c.grants.find((g) => g.userId === userId);
  if (!mine) throw new Error("benefit grant was not recorded");
  return c.grants
    .filter((g) => g.userId !== userId)
    .filter((g) => g.grantedAt < mine.grantedAt || (g.grantedAt === mine.grantedAt && g.userId < userId))
    .map((g) => g.userId);
}

async function log(store: SignalStore, userId: string, benefit: string, decision: BenefitDecision["decision"], c: Context) {
  const { grants, ...evidence } = c;
  await store.logDecision({ userId, benefit, decision, score: c.links[0]?.score ?? 0, links: evidence });
}

/**
 * Gate a free/subsidized benefit (trial, free credits, referral bonus, intro price).
 * The first account of a person keeps it; later same-person accounts (direct or transitive) are denied,
 * as are accounts tied to a banned one; likely ones, bursts and flagged accounts go to review.
 * Never use this to block login or paid usage.
 */
export async function checkBenefit(
  store: SignalStore,
  userId: string,
  benefit: string,
  opts: DetectOptions = {},
): Promise<BenefitDecision> {
  const c = await gather(store, userId, benefit, opts);
  const holders = c.grants.filter((g) => g.userId !== userId).map((g) => g.userId);
  const decision = decide(c, new Set(holders));
  await log(store, userId, benefit, decision, c);
  const { grants, ...rest } = c;
  return { decision, holders, ...rest };
}

/**
 * checkBenefit + record the grant when allowed, safe against concurrent claims without transactions:
 * record first, then re-check; among linked accounts the earliest grant (ties: lowest user id) keeps it,
 * later ones are revoked. Each claim's insert precedes its own re-check, so the later claimer always sees the other.
 * holdSeconds: hold the grant (referral rewards: your processor's dispute window); pay out only when
 * releaseDueBenefits releases it.
 */
export async function claimBenefit(
  store: SignalStore,
  userId: string,
  benefit: string,
  opts: DetectOptions & { holdSeconds?: number } = {},
): Promise<BenefitDecision> {
  const pre = await checkBenefit(store, userId, benefit, opts);
  if (pre.decision !== "grant") return pre;
  const releaseAt = opts.holdSeconds ? new Date(Date.now() + opts.holdSeconds * 1000) : undefined;
  await store.recordBenefit(userId, benefit, releaseAt ?? null);

  const c = await gather(store, userId, benefit, { ...opts, velocity: [] });
  const earlier = earlierThanMine({ ...c, flags: [] }, userId);
  const decision = decide({ ...c, flags: [] }, new Set(earlier));
  if (decision === "grant") return { ...pre, releaseAt };

  await store.revokeBenefit(userId, benefit);
  await log(store, userId, benefit, decision, c);
  const { grants, ...rest } = c;
  return { ...rest, bursts: pre.bursts, flags: pre.flags, decision, holders: earlier };
}

/**
 * Run on a schedule for each held benefit. Re-checks every due grant with today's evidence:
 * still clean → released (pay it out now); now tied to an earlier holder or a banned account → revoked;
 * newly suspicious (burst, flag, review-level tie) → left held for support.
 */
export async function releaseDueBenefits(
  store: SignalStore,
  benefit: string,
  opts: DetectOptions = {},
  now = new Date(),
): Promise<{ released: string[]; revoked: string[]; review: string[] }> {
  const out = { released: [] as string[], revoked: [] as string[], review: [] as string[] };
  for (const userId of await store.dueGrants(benefit, now)) {
    const c = await gather(store, userId, benefit, opts);
    const decision = decide(c, new Set(earlierThanMine(c, userId)));
    await log(store, userId, benefit, decision, c);
    if (decision === "grant") {
      await store.releaseBenefit(userId, benefit);
      out.released.push(userId);
    } else if (decision === "deny") {
      await store.revokeBenefit(userId, benefit);
      out.revoked.push(userId);
    } else out.review.push(userId);
  }
  return out;
}
