# Operating it

What support and the team do once detection is live. Code references are in `src/`.

## Daily / scheduled jobs
| Job | Cadence | Code |
|---|---|---|
| Refresh risk lists | daily (Tor: hourly) | `refreshLists(query)`; alert if a source is skipped 3 runs in a row |
| Release held rewards | hourly or daily, per held benefit | `releaseDueBenefits(store, "referral_reward")` → pay out `released`, cancel `revoked`, queue `review` |
| Purge old signals | daily | `select purge_account_signals()` |
| Cohort sweep | weekly (daily during an abuse wave) | `sweep(query, since)` → `sweepToMarkdown` to the support channel |
| Calibration | monthly, once there are ≥ 100 reviewed pairs | `calibrate(await calibrationExamples(query))` → a human decides what to change |

## Graded response, not grant/deny
Map the decision to a ladder instead of all-or-nothing:

| Decision | Free trial | Credits / referral |
|---|---|---|
| grant | full | full (referrals: held, see below) |
| review | short trial (e.g. 3 of 14 days) or card-required trial while support looks | small amount (e.g. 10%) now, rest after review |
| deny | paid plan only, with the "already used" message + appeal link | none, with the message + appeal link |

Aggressive bargain hunters (one account, every promo) are customers, not abusers: the gate only looks at multiple accounts.

## Holding rewards
- Referral and cash-like rewards: `claimBenefit(..., { holdSeconds })`. The grant counts as taken at once (blocks duplicates) but you pay out only when `releaseDueBenefits` releases it.
- Hold length: your processor's practical dispute window (e.g. 30 days), not the theoretical maximum. Disputes after that are rare and handled as clawbacks.
- Release re-checks with current evidence: ties formed during the hold (a new card match, a banned account) revoke it.

## Banning (confirmed abuse only)
Ban on confirmed evidence (fraudulent dispute, early-fraud warning, support-confirmed cluster), never on a score alone.
1. `addFlags(userId, ["banned"])` on each confirmed account; future accounts tied to it are denied benefits automatically.
2. Revoke sessions and API keys; cancel open checkouts and auto top-ups; stop renewals at period end.
3. Revoke unreleased held rewards (`revokeBenefit`); claw back released ones per your Terms.
4. Send the closure email (`templates/emails.*`), record who decided and why.
5. Keep the account soft-deleted and its signals for the period in your privacy policy, so it can't simply re-register.

## Unbanning and false positives
- Mark the pair: `account_link_overrides` with `false_positive` (stops the link) or `confirmed` (feeds calibration).
- Remove the `banned` flag, restore the benefit, send the "review resolved" email.
- The override is the exclusion list: the next sweep and every future claim respect it.

## Bot gate (before any account exists)
- `issueFormToken` when rendering the form; `checkSignupForm` on submit, plus the CAPTCHA and IP rate limit you already have.
- On failure, answer like a success and create nothing; log the reason. Telling a bot why it failed teaches it.
- Keep `minFillMs` low (3 s): password managers and autofill are fast. The honeypot must be invisible to screen readers too.

## Metrics worth watching
- Invalid-benefit rate: benefits later revoked or clawed back / benefits granted.
- Wrongly-withheld rate: appeals overturned / denials. If it climbs, lower confidences or move a kind to review.
- Review queue size and age; sweep clusters per week; share of signups with risk flags.
- Calibrate against a holdout: keep a small random share of reviews undecided by rules to see what the rules miss.
