// Persistence port + two adapters: in-memory (tests, prototypes) and Postgres (any driver).
import { BlockList, isIP } from "node:net";
import type { Signal, SignalKind } from "./signals.ts";
import { domainSuffixes, type IpKind, type RiskLists } from "./risk.ts";

export interface Match {
  userId: string; // the OTHER account
  kind: SignalKind;
  valueHash: string;
  shareCount: number; // how many accounts in total hold this value
}

export interface Grant {
  userId: string;
  grantedAt: number; // monotonic order key (epoch µs in Postgres)
}

export interface DecisionLog {
  userId: string;
  benefit: string;
  decision: "grant" | "deny" | "review";
  score: number;
  links: unknown;
}

export type ShareCaps = Partial<Record<SignalKind, number>>;

/** One rule per kind: at most `max` accounts first seen with the same value within the window. */
export interface VelocityRule {
  kind: SignalKind;
  windowSeconds: number;
  max: number;
}

export interface SignalStore {
  addSignals(userId: string, signals: Signal[]): Promise<void>;
  /** Values shared by more accounts than their cap must be skipped by the store itself (bounded work). */
  findMatches(userId: string, caps: ShareCaps): Promise<Match[]>;
  falsePositives(userId: string): Promise<Set<string>>;
  /** For each of the user's values covered by a rule: accounts (incl. this one) first seen with it inside the window. */
  velocity(userId: string, rules: VelocityRule[]): Promise<{ kind: SignalKind; count: number }[]>;
  grantsFor(userIds: string[], benefit: string): Promise<Grant[]>;
  /** releaseAt set ⇒ held grant (counts as taken, pay out only after releaseDueBenefits). */
  recordBenefit(userId: string, benefit: string, releaseAt?: Date | null): Promise<void>;
  revokeBenefit(userId: string, benefit: string): Promise<void>;
  dueGrants(benefit: string, now: Date): Promise<string[]>;
  releaseBenefit(userId: string, benefit: string): Promise<void>;
  usersWithFlag(userIds: string[], flag: string): Promise<string[]>;
  logDecision(entry: DecisionLog): Promise<void>;
  addFlags(userId: string, flags: string[]): Promise<void>;
  flags(userId: string): Promise<string[]>;
}

const IP_KIND_ORDER: IpKind[] = ["tor", "vpn", "datacenter"];

export class MemoryStore implements SignalStore, RiskLists {
  risky = new Map<IpKind, BlockList>(IP_KIND_ORDER.map((k) => [k, new BlockList()]));
  disposable = new Set<string>();
  accountFlags = new Map<string, Set<string>>();
  signals = new Map<string, Set<string>>(); // "kind:hash" -> userIds
  firstSeen = new Map<string, number>(); // "kind:hash|user" -> epoch ms
  cleared = new Set<string>(); // "a|b" sorted pair
  grants = new Map<string, number>(); // "user|benefit" -> order
  decisions: DecisionLog[] = [];
  private clock = 0;

  async addSignals(userId: string, signals: Signal[]) {
    for (const s of signals) {
      const key = `${s.kind}:${s.valueHash}`;
      if (!this.signals.has(key)) this.signals.set(key, new Set());
      this.signals.get(key)!.add(userId);
      if (!this.firstSeen.has(`${key}|${userId}`)) this.firstSeen.set(`${key}|${userId}`, Date.now());
    }
  }
  async velocity(userId: string, rules: VelocityRule[]) {
    const out: { kind: SignalKind; count: number }[] = [];
    for (const [key, users] of this.signals) {
      const rule = users.has(userId) && rules.find((r) => key.startsWith(`${r.kind}:`));
      if (!rule) continue;
      const since = Date.now() - rule.windowSeconds * 1000;
      const count = [...users].filter((u) => (this.firstSeen.get(`${key}|${u}`) ?? 0) >= since).length;
      out.push({ kind: rule.kind, count });
    }
    return out;
  }
  async findMatches(userId: string, caps: ShareCaps) {
    const out: Match[] = [];
    for (const [key, users] of this.signals) {
      if (!users.has(userId)) continue;
      const [kind, valueHash] = key.split(":") as [SignalKind, string];
      if (users.size > (caps[kind] ?? 1000)) continue;
      for (const other of users) {
        if (other !== userId) out.push({ userId: other, kind, valueHash, shareCount: users.size });
      }
    }
    return out;
  }
  async falsePositives(userId: string) {
    const out = new Set<string>();
    for (const pair of this.cleared) {
      const [a, b] = pair.split("|");
      if (a === userId) out.add(b);
      if (b === userId) out.add(a);
    }
    return out;
  }
  markFalsePositive(a: string, b: string) {
    this.cleared.add([a, b].sort().join("|"));
  }
  async grantsFor(userIds: string[], benefit: string) {
    return userIds.flatMap((u) => {
      const t = this.grants.get(`${u}|${benefit}`);
      return t === undefined ? [] : [{ userId: u, grantedAt: t }];
    });
  }
  holds = new Map<string, number>(); // "user|benefit" -> release epoch ms
  async recordBenefit(userId: string, benefit: string, releaseAt?: Date | null) {
    const key = `${userId}|${benefit}`;
    if (this.grants.has(key)) return;
    this.grants.set(key, ++this.clock);
    if (releaseAt) this.holds.set(key, releaseAt.getTime());
  }
  async revokeBenefit(userId: string, benefit: string) {
    this.grants.delete(`${userId}|${benefit}`);
    this.holds.delete(`${userId}|${benefit}`);
  }
  async dueGrants(benefit: string, now: Date) {
    return [...this.holds]
      .filter(([key, t]) => key.endsWith(`|${benefit}`) && t <= now.getTime())
      .map(([key]) => key.slice(0, -benefit.length - 1));
  }
  async releaseBenefit(userId: string, benefit: string) {
    this.holds.delete(`${userId}|${benefit}`);
  }
  async usersWithFlag(userIds: string[], flag: string) {
    return userIds.filter((u) => this.accountFlags.get(u)?.has(flag));
  }
  async logDecision(entry: DecisionLog) {
    this.decisions.push(entry);
  }
  async addFlags(userId: string, flags: string[]) {
    if (!this.accountFlags.has(userId)) this.accountFlags.set(userId, new Set());
    for (const f of flags) this.accountFlags.get(userId)!.add(f);
  }
  async flags(userId: string) {
    return [...(this.accountFlags.get(userId) ?? [])];
  }
  /** Test/prototype helper: "1.2.3.0/24" or a single IP. */
  addRiskNetwork(kind: IpKind, network: string) {
    const [ip, prefix] = network.split("/");
    const type = isIP(ip) === 6 ? "ipv6" : "ipv4";
    if (prefix) this.risky.get(kind)!.addSubnet(ip, Number(prefix), type);
    else this.risky.get(kind)!.addAddress(ip, type);
  }
  async ipKind(ip: string) {
    const type = isIP(ip) === 6 ? "ipv6" : "ipv4";
    return IP_KIND_ORDER.find((k) => this.risky.get(k)!.check(ip, type)) ?? null;
  }
  async isDisposableDomain(domain: string) {
    return domainSuffixes(domain).some((d) => this.disposable.has(d));
  }
}

/** Matches node-postgres; wrap other drivers (postgres.js, Prisma $queryRawUnsafe, Drizzle) to this shape. */
export type Query = (text: string, params: unknown[]) => Promise<{ rows: any[] }>;

/** Tables and function come from sql/001_multi_account.sql. Connect as a role that bypasses its RLS. */
export class PgStore implements SignalStore, RiskLists {
  private query: Query;
  constructor(query: Query) {
    this.query = query;
  }

  async addSignals(userId: string, signals: Signal[]) {
    if (!signals.length) return;
    const params: unknown[] = [userId];
    const values = signals.map((s) => {
      params.push(s.kind, s.valueHash);
      return `($1, $${params.length - 1}, $${params.length})`;
    });
    await this.query(
      `insert into account_signals (user_id, kind, value_hash) values ${values.join(", ")}
       on conflict (user_id, kind, value_hash) do update set last_seen_at = now()`,
      params,
    );
  }
  async findMatches(userId: string, caps: ShareCaps) {
    const { rows } = await this.query(`select * from find_signal_matches($1, $2::jsonb)`, [
      userId,
      JSON.stringify(caps),
    ]);
    return rows.map((r) => ({
      userId: String(r.other_user_id),
      kind: r.kind,
      valueHash: r.value_hash,
      shareCount: Number(r.share_count),
    }));
  }
  async falsePositives(userId: string) {
    const { rows } = await this.query(
      `select case when user_a = $1 then user_b else user_a end as other
         from account_link_overrides
        where verdict = 'false_positive' and $1 in (user_a, user_b)`,
      [userId],
    );
    return new Set(rows.map((r) => String(r.other)));
  }
  async velocity(userId: string, rules: VelocityRule[]) {
    const windows = Object.fromEntries(rules.map((r) => [r.kind, r.windowSeconds]));
    const { rows } = await this.query(`select * from signal_velocity($1, $2::jsonb)`, [userId, JSON.stringify(windows)]);
    return rows.map((r) => ({ kind: r.kind as SignalKind, count: Number(r.recent) }));
  }
  async grantsFor(userIds: string[], benefit: string) {
    const { rows } = await this.query(
      `select user_id, (extract(epoch from granted_at) * 1000000)::bigint as granted_us
         from benefit_grants where benefit = $1 and user_id = any($2)`,
      [benefit, userIds],
    );
    return rows.map((r) => ({ userId: String(r.user_id), grantedAt: Number(r.granted_us) }));
  }
  async recordBenefit(userId: string, benefit: string, releaseAt?: Date | null) {
    // clock_timestamp(), not now(): concurrent claims must get distinct, real-time order keys
    await this.query(
      `insert into benefit_grants (user_id, benefit, granted_at, release_at) values ($1, $2, clock_timestamp(), $3)
       on conflict do nothing`,
      [userId, benefit, releaseAt ?? null],
    );
  }
  async revokeBenefit(userId: string, benefit: string) {
    await this.query(`delete from benefit_grants where user_id = $1 and benefit = $2`, [userId, benefit]);
  }
  async dueGrants(benefit: string, now: Date) {
    const { rows } = await this.query(
      `select user_id from benefit_grants where benefit = $1 and release_at is not null and release_at <= $2
        order by granted_at`,
      [benefit, now],
    );
    return rows.map((r) => String(r.user_id));
  }
  async releaseBenefit(userId: string, benefit: string) {
    await this.query(`update benefit_grants set release_at = null where user_id = $1 and benefit = $2`, [
      userId,
      benefit,
    ]);
  }
  async usersWithFlag(userIds: string[], flag: string) {
    if (!userIds.length) return [];
    const { rows } = await this.query(`select user_id from account_risk_flags where flag = $1 and user_id = any($2)`, [
      flag,
      userIds,
    ]);
    return rows.map((r) => String(r.user_id));
  }
  async logDecision(e: DecisionLog) {
    await this.query(
      `insert into account_link_decisions (user_id, benefit, decision, score, links) values ($1, $2, $3, $4, $5::jsonb)`,
      [e.userId, e.benefit, e.decision, e.score, JSON.stringify(e.links)],
    );
  }
  async addFlags(userId: string, flags: string[]) {
    if (!flags.length) return;
    await this.query(
      `insert into account_risk_flags (user_id, flag) select $1, unnest($2::text[]) on conflict do nothing`,
      [userId, flags],
    );
  }
  async flags(userId: string) {
    const { rows } = await this.query(`select flag from account_risk_flags where user_id = $1`, [userId]);
    return rows.map((r) => String(r.flag));
  }
  async ipKind(ip: string) {
    if (!isIP(ip)) return null;
    const { rows } = await this.query(
      `select kind from risk_networks where network >>= $1::inet
        order by array_position(array['tor','vpn','datacenter'], kind) limit 1`,
      [ip],
    );
    return (rows[0]?.kind as IpKind | undefined) ?? null;
  }
  async isDisposableDomain(domain: string) {
    const { rows } = await this.query(`select 1 from risk_domains where domain = any($1) limit 1`, [
      domainSuffixes(domain),
    ]);
    return rows.length > 0;
  }
}
