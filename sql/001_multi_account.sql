-- Multi-account detection: signals, links, benefit grants, decisions, overrides.
-- Postgres 13+. user_id is text so it fits uuid/int/string ids; change it to your users.id type
-- and add "references users(id) on delete cascade" to each user column.

create table if not exists account_signals (
  user_id       text        not null,
  kind          text        not null check (kind in
                  ('card','card_partial','oauth','document','phone','email','device','billing','ip')),
  value_hash    text        not null,             -- HMAC-SHA256(secret, kind:normalized_value), hex
  created_at    timestamptz not null default now(),
  last_seen_at  timestamptz not null default now(),
  primary key (user_id, kind, value_hash)
);
create index if not exists account_signals_value_idx on account_signals (kind, value_hash);

-- Which free/subsidized benefit each account already received (trial, free_credits, referral...).
create table if not exists benefit_grants (
  user_id    text        not null,
  benefit    text        not null,
  granted_at timestamptz not null default now(),
  primary key (user_id, benefit)
);

-- Grants are evidence: rows can't be rewritten (deletes still happen through the account cascade).
create or replace function benefit_grants_immutable() returns trigger language plpgsql as $$
begin
  raise exception 'benefit_grants rows are permanent';
end $$;
drop trigger if exists benefit_grants_no_update on benefit_grants;
create trigger benefit_grants_no_update before update on benefit_grants
  for each row execute function benefit_grants_immutable();

-- Proof of which Terms/Privacy version each user accepted (needed to enforce the one-account clause).
create table if not exists terms_acceptances (
  user_id     text        not null,
  document    text        not null check (document in ('terms','privacy')),
  version     text        not null,           -- e.g. '2026-11-30'
  accepted_at timestamptz not null default now(),
  primary key (user_id, document, version)
);

-- Support decisions about a pair of accounts. user_a < user_b keeps one row per pair.
create table if not exists account_link_overrides (
  user_a     text        not null,
  user_b     text        not null,
  verdict    text        not null check (verdict in ('false_positive','confirmed')),
  note       text,
  decided_by text        not null,
  created_at timestamptz not null default now(),
  primary key (user_a, user_b),
  check (user_a < user_b)
);

-- Audit trail: every gate decision, so support can explain it.
create table if not exists account_link_decisions (
  id         bigserial   primary key,
  user_id    text        not null,
  benefit    text        not null,
  decision   text        not null check (decision in ('grant','deny','review')),
  score      int         not null,
  links      jsonb       not null default '[]',
  created_at timestamptz not null default now()
);
create index if not exists account_link_decisions_user_idx on account_link_decisions (user_id, created_at desc);

-- Other accounts sharing any signal with p_user_id, plus how many accounts share each value.
create or replace function find_signal_matches(p_user_id text)
returns table (other_user_id text, kind text, value_hash text, share_count bigint)
language sql stable as $$
  with mine as (
    select kind, value_hash from account_signals where user_id = p_user_id
  ), shared as (
    select s.user_id, s.kind, s.value_hash
      from account_signals s
      join mine m on m.kind = s.kind and m.value_hash = s.value_hash
  ), counts as (
    select kind, value_hash, count(*) as share_count from shared group by kind, value_hash
  )
  select sh.user_id, sh.kind, sh.value_hash, c.share_count
    from shared sh
    join counts c using (kind, value_hash)
   where sh.user_id <> p_user_id;
$$;

-- Support view: everything linked to one account, strongest first.
-- select * from find_signal_matches('<user id>') order by kind;

-- Retention: run daily (pg_cron, a scheduled function, or your job runner).
-- Keep the periods in sync with the privacy policy.
create or replace function purge_account_signals()
returns void language sql as $$
  delete from account_signals where kind = 'ip'     and last_seen_at < now() - interval '90 days';
  delete from account_signals where kind = 'device' and last_seen_at < now() - interval '400 days';
  delete from account_link_decisions where created_at < now() - interval '2 years';
$$;

-- Lock these down: only the backend (service role) should touch them.
-- Supabase/InsForge: enable RLS with no policies for anon/authenticated, e.g.
--   alter table account_signals enable row level security;  (repeat for each table)
-- revoke execute on function find_signal_matches(text) from public;
