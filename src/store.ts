// Persistence port + two adapters: in-memory (tests, prototypes) and Postgres (any driver).
import type { Signal, SignalKind } from "./signals.ts";

export interface Match {
  userId: string; // the OTHER account
  kind: SignalKind;
  valueHash: string;
  shareCount: number; // how many accounts in total hold this value
}

export interface DecisionLog {
  userId: string;
  benefit: string;
  decision: "grant" | "deny" | "review";
  score: number;
  links: unknown;
}

export interface SignalStore {
  addSignals(userId: string, signals: Signal[]): Promise<void>;
  findMatches(userId: string): Promise<Match[]>;
  falsePositives(userId: string): Promise<Set<string>>;
  usersWithBenefit(userIds: string[], benefit: string): Promise<string[]>;
  recordBenefit(userId: string, benefit: string): Promise<void>;
  logDecision(entry: DecisionLog): Promise<void>;
}

export class MemoryStore implements SignalStore {
  signals = new Map<string, Set<string>>(); // "kind:hash" -> userIds
  cleared = new Set<string>(); // "a|b" sorted pair
  grants = new Set<string>(); // "user|benefit"
  decisions: DecisionLog[] = [];

  async addSignals(userId: string, signals: Signal[]) {
    for (const s of signals) {
      const key = `${s.kind}:${s.valueHash}`;
      if (!this.signals.has(key)) this.signals.set(key, new Set());
      this.signals.get(key)!.add(userId);
    }
  }
  async findMatches(userId: string) {
    const out: Match[] = [];
    for (const [key, users] of this.signals) {
      if (!users.has(userId)) continue;
      const [kind, valueHash] = key.split(":") as [SignalKind, string];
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
  async usersWithBenefit(userIds: string[], benefit: string) {
    return userIds.filter((u) => this.grants.has(`${u}|${benefit}`));
  }
  async recordBenefit(userId: string, benefit: string) {
    this.grants.add(`${userId}|${benefit}`);
  }
  async logDecision(entry: DecisionLog) {
    this.decisions.push(entry);
  }
}

/** Matches node-postgres; wrap other drivers (postgres.js, Prisma $queryRawUnsafe, Drizzle) to this shape. */
export type Query = (text: string, params: unknown[]) => Promise<{ rows: any[] }>;

/** Tables and function come from sql/001_multi_account.sql. */
export class PgStore implements SignalStore {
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
  async findMatches(userId: string) {
    const { rows } = await this.query(`select * from find_signal_matches($1)`, [userId]);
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
  async usersWithBenefit(userIds: string[], benefit: string) {
    const { rows } = await this.query(
      `select user_id from benefit_grants where benefit = $1 and user_id = any($2)`,
      [benefit, userIds],
    );
    return rows.map((r) => String(r.user_id));
  }
  async recordBenefit(userId: string, benefit: string) {
    await this.query(
      `insert into benefit_grants (user_id, benefit) values ($1, $2) on conflict do nothing`,
      [userId, benefit],
    );
  }
  async logDecision(e: DecisionLog) {
    await this.query(
      `insert into account_link_decisions (user_id, benefit, decision, score, links) values ($1, $2, $3, $4, $5::jsonb)`,
      [e.userId, e.benefit, e.decision, e.score, JSON.stringify(e.links)],
    );
  }
}
