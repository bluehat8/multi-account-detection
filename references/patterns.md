# Field-tested patterns

Patterns that already worked in real projects (school enrollment, lending SaaS, contractor marketplace).
Reuse them when wiring detection into an app.

## Detection UX: a hint is evidence, not a decision
- Store the match as evidence on the record (`duplicate_hints jsonb`, or `account_link_decisions`), with **which field matched**: `phone`, `identification`, `phone_and_identification`, `card`...
- Explain it in one sentence for the reviewer: "Matches an existing customer by phone and ID; review before approving." Never promise an outcome the backend doesn't store.
- Risk is higher when the match is an **existing, active customer** than another pending signup.
- Families break hard blocks: siblings share a parent's phone/ID, couples share a card. Where that is normal, make the match a **warning** (review queue), not a block. Keep hard blocks for strong + unusual signals.
- Recompute hints when an admin edits identity fields (phone, ID); exclude the record itself (`id <> current_id`) so it never matches its own source.
- Scope duplicates to what matters: "one trial per person", "one entry per tournament per person" — not "one row per phone" globally.

## Normalize the same way everywhere
- One rule per field, identical in app code and SQL (comment both sides: "must match X"). Phone → digits (`regexp_replace(phone, '\D', '', 'g')`); ID → upper, no spaces/dashes/dots; names → accents stripped, spaces collapsed.
- Index the normalized column (partial index `where col is not null`).

## Enforce the benefit in the database
- Unique partial index for "one per account": `create unique index on access_grants(owner_id) where kind = 'trial';`
- Consumptions/grants are permanent (trigger blocks update/delete) — they are the evidence.
- Eligibility as a function returning **ordered reason codes** (`TRIAL_ALREADY_USED`, `LINKED_ACCOUNT_USED_TRIAL`, `TRIAL_NOT_AVAILABLE`) mapped to plain user messages in one place.
- The person-level check (`checkBenefit`) goes right before the account-level insert.

## Offer switch
- One config row: `offer_mode in ('closed','trial_only','trial_and_paid','paid_only')`, changed only through an admin function with optimistic `revision` check and an audit row (from, to, actor, reason). Lets you turn trials off during an abuse wave without a deploy.

## Stop bulk/bot account creation
- CAPTCHA (e.g. Cloudflare Turnstile) on signup/login, verified **server-side**: check `success`, expected `hostname` and `action`, timeout ~10 s, fail closed, never log the token.
- Rate limit signup/login per IP (e.g. 10 / 5 min) and sensitive actions per **user id + IP**. Never key limits on email (attacker-chosen). Return 429 with a stable error code.
- Email confirmation (OTP or link) before any benefit is granted.

## Identity linking
- "Authenticating is not linking": an anonymous OAuth login must never attach itself to an existing password account with the same email; linking a provider only from an already authenticated session.
- Key OAuth identities by the provider's stable id (GitHub numeric `id`, OIDC `sub`).

## Payments
- Verify webhook signatures; deduplicate events durably by provider event id (retries can arrive days later, so don't rely on a short timestamp window).
- Idempotency key on checkout (unique index on `(tenant_id, checkout_request_id)`), and at most one unresolved checkout per account.
- Card fingerprint when the provider offers it; BIN+last4+expiry otherwise. Never handle raw PANs.
- Stronger device signal (optional): the payment provider's device-fingerprint SDK (e.g. CyberSource/ThreatMetrix through the gateway) — pin the script hash, bind it to the session with a nonce + expiry, one attempt per session.

## Evidence for disputes
- Record terms/privacy acceptance server-side with version and timestamp (a checkbox alone proves nothing).
- Audit table for plan/benefit changes: previous, new, reason, actor, timestamps, revoked reason.
- Signup attribution (UTM, click ids) stored on the account is a weak extra linking signal.
