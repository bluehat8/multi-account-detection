---
name: multi-account-detection
description: Add duplicate / multi-account detection to an app so one person can't farm free tiers, trials, promo or subsidized credits with several accounts. Links accounts by payment card fingerprint (Stripe), OAuth identity (GitHub/Google), normalized email, device and IP, scores the link, and gates only the free/subsidized benefits. Use when the user asks for "one account per user", multi-account or duplicate account detection, trial/free-tier/referral abuse prevention, "detectar cuentas múltiples", "cuentas duplicadas", "abuso de prueba gratis".
---

# Multi-account detection

Goal: know when several accounts belong to the same person, and stop that person from collecting free or subsidized value more than once. Paid usage is not the problem; giveaways are.

## 1. Look before building

- Find the stack: DB (Postgres, InsForge, Supabase, Prisma...), auth (OAuth providers, email/password), payments (Stripe?), where signup / login / checkout / credit grants happen.
- Find what is actually given away: trial days, free credits, free quota, referral bonus, plan subsidy. Those are the only places you enforce.
- Reuse the project's existing tables, migrations style, webhook handler and admin tooling. Don't add a fraud SaaS or a new dependency unless the user asks.

## 2. Signals (strongest first)

| Signal | Strength | How to get it |
|---|---|---|
| Card fingerprint | Strong | Stripe `PaymentMethod.card.fingerprint` (same card ⇒ same value across customers). Read it in the existing webhook (`checkout.session.completed`, `invoice.paid`, `payment_method.attached`). |
| OAuth subject | Strong | Provider's stable user id (GitHub `id`, Google `sub`), never the username/email. Should already be UNIQUE: one provider identity ⇒ one account. |
| Verified phone | Strong | Only if the app already verifies phones. Normalize to E.164. |
| Normalized email | Medium | See `normalizeEmail` below. |
| Device id | Medium | A long-lived random id in a first-party cookie/localStorage set at signup. Optional: open-source FingerprintJS if already installed. |
| Billing name + postal code | Medium | From the payment provider. |
| IP / ASN | Weak | Shared Wi-Fi, CGNAT and offices make it noisy. Never act on IP alone. |
| Similar email local part, signup timing | Weak | Tie-breakers only. |

```ts
// gmail ignores dots and +tags; most providers ignore +tags
export function normalizeEmail(raw: string): string {
  const [local, domain] = raw.trim().toLowerCase().split("@");
  if (!local || !domain) return raw.trim().toLowerCase();
  const d = domain === "googlemail.com" ? "gmail.com" : domain;
  let l = local.split("+")[0];
  if (d === "gmail.com") l = l.replace(/\./g, "");
  return `${l}@${d}`;
}
```

## 3. Storage

One table, values hashed with a server secret (HMAC), so raw cards/IPs/devices are never stored in it.

```sql
create table account_signals (
  user_id    uuid not null references users(id) on delete cascade,
  kind       text not null,          -- 'card','oauth','email','device','phone','ip'
  value_hash text not null,          -- hmac_sha256(SIGNALS_SECRET, kind || ':' || value)
  created_at timestamptz not null default now(),
  primary key (user_id, kind, value_hash)
);
create index on account_signals (kind, value_hash);
```

Record signals at signup, login (device, ip) and in the payment webhook (card). Upsert, ignore duplicates.

Linked accounts for a user:

```sql
select o.user_id, array_agg(distinct o.kind) as shared
from account_signals me
join account_signals o
  on o.kind = me.kind and o.value_hash = me.value_hash and o.user_id <> me.user_id
where me.user_id = $1
group by o.user_id;
```

## 4. Scoring and decision

Weights (tune per product): card 100, oauth 100, phone 80, device 50, email 50, billing 40, ip 10.
Score a pair = sum of distinct shared kinds.

- **≥ 100** → same person. Don't grant the free/subsidized benefit again.
- **50–99** → flag for review; grant nothing new that's free until reviewed.
- **< 50** → ignore.

Rules:
- Enforce only where value is given (trial start, free credit grant, referral payout, discounted plan). Never block login or paid usage automatically.
- The first account keeps its benefits; later linked accounts get the paid-only experience.
- Log every decision (user, linked ids, kinds, score) so support can explain it.
- Give support a way to see linked accounts (reuse the existing admin page/CLI) and to mark a link as false positive (e.g. family sharing a card) — store it and respect it in the check.

### Consolidation flow (when a person already has several accounts)

1. Notify by email: list the linked accounts, the rule, and a deadline (e.g. 14 days) to pick one.
2. Paid plans on the other accounts cancel at period end (no new renewals); nothing is deleted yet.
3. After the deadline, close the others and keep the chosen one. Export/transfer data first if the product allows.
4. Only skip notice for clear bad faith (bot-created accounts, chargebacks, resold access).

Refunds: a paid renewal on an account being closed that shows ~0% usage → refund or credit it to the kept account. Refusing it reads as punishing a paying customer and invites chargebacks. Cause-based terminations (fraud, bots, resale) can stay non-refundable.

## 5. Policy text and legal (don't skip)

Draft or update these in the project's own Terms / Privacy pages (adapt wording, don't copy any vendor's text):

**Terms — one account per person**
- Each individual may hold one account; extra accounts via different emails, names, cards or devices are a breach.
- Explicitly covers free tiers, trials, intro/low-cost plans, promo and referral credits.
- No automated (bot/script) account creation.
- Define "person" and the allowed exceptions: work accounts under an organization, family members sharing a card (reviewable).
- Consequences in steps: notice → choose one account by a date → close the rest; immediate action only for fraud/bots/resale. Avoid "without notice" for honest duplicates — it contradicts a cure-period clause and is hard to defend.
- Appeal path: a support address where a flagged user can contest a link.
- Free/promo credits: no cash value, non-transferable, revocable if obtained through duplicate accounts.
- Refund clause that matches the consolidation rule above, stated in the same place.

**Privacy policy — must match the Terms**
- List the signals used to link accounts (email, payment fingerprint from the payment processor, OAuth identity, device id, IP/network, usage patterns) and the purpose: fraud and abuse prevention. Put it in the privacy policy, not only in the Terms.
- Name the processors involved (payment provider, auth provider, analytics).
- Give concrete retention numbers (e.g. IP 90 days, other signals while the account exists + 12 months for closed-for-abuse accounts) instead of "as long as necessary".
- Say what happens to the data of closed linked accounts.
- EU/EEA/UK consumers: keep the 14-day withdrawal right; unused paid periods are refundable under it.
- Fintech / regulated apps: check local data-protection law before storing device or IP signals.

**UX**
- Tell the user why a benefit wasn't granted, in plain words, with the support contact. Don't silently ban.
- Retention job: delete `ip` rows after the stated period; cascade on account deletion.

## 6. Tests

At minimum: `normalizeEmail` cases (dots, +tags, googlemail, uppercase), two users sharing a card are linked with score ≥ 100, sharing only an IP stays < 50, the free credit grant is skipped for the second linked account, a false-positive override restores it.
