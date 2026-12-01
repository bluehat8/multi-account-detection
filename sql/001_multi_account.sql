-- Multi-account detection: signals, links, benefit grants, decisions, overrides.
-- Postgres 13+. user_id is text so it fits uuid/int/string ids; change it to your users.id type
-- and add "references users(id) on delete cascade" to each user column.

create table if not exists account_signals (
  user_id       text        not null,
  kind          text        not null check (kind in
                  ('card','card_partial','oauth','document','phone','email','email_stem','device','billing','ip')),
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
-- Held grants (referral rewards during the dispute window): pay out only after release_at, once re-checked.
alter table benefit_grants add column if not exists release_at timestamptz;
create index if not exists benefit_grants_due_idx on benefit_grants (benefit, release_at) where release_at is not null;

-- Grants are evidence: rows can't be rewritten, except releasing a hold (release_at → null).
-- Deletes happen only through the account cascade, claimBenefit's race guard and hold revocation
-- (the backend role); clients have no access at all (see RLS below).
create or replace function benefit_grants_immutable() returns trigger language plpgsql as $$
begin
  if new.user_id = old.user_id and new.benefit = old.benefit and new.granted_at = old.granted_at
     and old.release_at is not null and new.release_at is null then
    return new;
  end if;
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
-- p_caps = {"ip":20,"device":10,...}: a value held by more accounts than its cap (default 1000) is
-- skipped. Counting stops at cap+1 index rows, so a hot value (CGNAT IP, planted device id)
-- costs bounded work instead of returning every account that shares it.
drop function if exists find_signal_matches(text);
create or replace function find_signal_matches(p_user_id text, p_caps jsonb default '{}')
returns table (other_user_id text, kind text, value_hash text, share_count bigint)
language sql stable as $$
  with mine as (
    select m.kind, m.value_hash, coalesce((p_caps ->> m.kind)::int, 1000) as cap
      from account_signals m
     where m.user_id = p_user_id
  ), sized as (
    select mine.kind, mine.value_hash, c.n
      from mine
     cross join lateral (
       select count(*) as n from (
         select 1 from account_signals s
          where s.kind = mine.kind and s.value_hash = mine.value_hash
          limit mine.cap + 1
       ) x
     ) c
     where c.n <= mine.cap
  )
  select s.user_id, s.kind, s.value_hash, sized.n
    from sized
    join account_signals s on s.kind = sized.kind and s.value_hash = sized.value_hash
   where s.user_id <> p_user_id;
$$;

-- Velocity: for each of the user's values whose kind has a window in p_windows ({"device":86400,...}),
-- how many accounts were first seen with that value inside the window (bounded at 1001).
-- Uses created_at = first time that account presented the value.
create or replace function signal_velocity(p_user_id text, p_windows jsonb)
returns table (kind text, value_hash text, recent bigint)
language sql stable as $$
  select m.kind, m.value_hash, c.n
    from account_signals m
   cross join lateral (
     select count(*) as n from (
       select 1 from account_signals s
        where s.kind = m.kind and s.value_hash = m.value_hash
          and s.created_at >= now() - make_interval(secs => (p_windows ->> m.kind)::int)
        limit 1001
     ) x
   ) c
   where m.user_id = p_user_id and p_windows ? m.kind;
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

-- Risk lists, refreshed by src/lists.ts (disposable email domains, Tor exits, VPN/datacenter ranges).
-- They flag an account; they never link two accounts.
create table if not exists risk_domains (
  domain     text        not null,              -- lowercase, e.g. 'mailinator.com'
  source     text        not null,
  updated_at timestamptz not null default now(),
  primary key (domain, source)
);
create table if not exists risk_networks (
  network    cidr        not null,
  kind       text        not null check (kind in ('tor','vpn','datacenter')),
  source     text        not null,
  updated_at timestamptz not null default now(),
  primary key (network, kind, source)
);
create index if not exists risk_networks_gist on risk_networks using gist (network inet_ops);

-- Flags raised on an account (disposable_email, tor_ip, vpn_ip, datacenter_ip...).
create table if not exists account_risk_flags (
  user_id    text        not null,
  flag       text        not null,
  created_at timestamptz not null default now(),
  primary key (user_id, flag)
);

-- Backend-only. On Supabase/InsForge/PostgREST-style platforms, tables in "public" are reachable
-- by client roles by default: without this, any signed-in user could read who is linked to whom,
-- mark their own link as a false positive, or delete a grant to claim a benefit again.
-- RLS with no policies denies every role except the table owner and BYPASSRLS roles (service_role).
-- Plain Postgres with a non-owner app role: give that role BYPASSRLS or add a policy for it.
alter table account_signals        enable row level security;
alter table benefit_grants         enable row level security;
alter table account_link_overrides enable row level security;
alter table account_link_decisions enable row level security;
alter table terms_acceptances      enable row level security;
alter table risk_domains           enable row level security;
alter table risk_networks          enable row level security;
alter table account_risk_flags     enable row level security;
revoke all on account_signals, benefit_grants, account_link_overrides, account_link_decisions, terms_acceptances, risk_domains, risk_networks, account_risk_flags from public;
revoke execute on function find_signal_matches(text, jsonb), signal_velocity(text, jsonb), purge_account_signals() from public;
do $$
declare r text;
begin
  foreach r in array array['anon', 'authenticated'] loop
    if exists (select 1 from pg_roles where rolname = r) then
      execute format('revoke all on account_signals, benefit_grants, account_link_overrides, account_link_decisions, terms_acceptances, risk_domains, risk_networks, account_risk_flags from %I', r);
      execute format('revoke all on sequence account_link_decisions_id_seq from %I', r);
      execute format('revoke execute on function find_signal_matches(text, jsonb), signal_velocity(text, jsonb), purge_account_signals() from %I', r);
    end if;
  end loop;
end $$;
