-- Application tally: Supabase setup
--
-- BEFORE YOU RUN THIS: replace CHANGE-ME-TO-A-LONG-PASSCODE (one place, near the
-- bottom of the first block) with your own passcode. Use something long, such as
-- three or four random words. Do not commit your real passcode to GitHub.
--
-- Run it in Supabase: SQL Editor > New query > paste > Run.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.tracker_days (
  day date primary key,
  applications int not null check (applications > 0 and applications <= 999)
);

create table if not exists public.tracker_settings (
  id int primary key default 1 check (id = 1),
  goal int not null default 5 check (goal between 1 and 99),
  passcode_hash text not null
);

-- Row level security on with no policies: nobody can read or write the tables
-- directly with the public key. All access goes through the functions below,
-- which check your passcode first.
alter table public.tracker_days enable row level security;
alter table public.tracker_settings enable row level security;

insert into public.tracker_settings (id, goal, passcode_hash)
values (1, 5, extensions.crypt('CHANGE-ME-TO-A-LONG-PASSCODE', extensions.gen_salt('bf')))
on conflict (id) do nothing;

create or replace function public.tracker_check(p text)
returns boolean
language sql
security definer
set search_path = public, extensions
as $$
  select exists (
    select 1 from tracker_settings
    where id = 1 and passcode_hash = crypt(p, passcode_hash)
  );
$$;

-- Only the other functions below may call the check directly.
revoke all on function public.tracker_check(text) from public, anon, authenticated;

create or replace function public.tracker_get(p text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if not tracker_check(p) then
    raise exception 'bad passcode' using errcode = '28000';
  end if;
  return jsonb_build_object(
    'goal', (select goal from tracker_settings where id = 1),
    'days', coalesce(
      (select jsonb_object_agg(day::text, applications) from tracker_days),
      '{}'::jsonb
    )
  );
end;
$$;

create or replace function public.tracker_set_day(p text, d date, n int)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if not tracker_check(p) then
    raise exception 'bad passcode' using errcode = '28000';
  end if;
  if n <= 0 then
    delete from tracker_days where day = d;
  else
    insert into tracker_days (day, applications) values (d, least(n, 999))
    on conflict (day) do update set applications = excluded.applications;
  end if;
end;
$$;

create or replace function public.tracker_set_goal(p text, g int)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if not tracker_check(p) then
    raise exception 'bad passcode' using errcode = '28000';
  end if;
  update tracker_settings set goal = greatest(1, least(g, 99)) where id = 1;
end;
$$;

-- To change your passcode later, run this on its own:
--   update public.tracker_settings
--   set passcode_hash = extensions.crypt('your new passcode', extensions.gen_salt('bf'))
--   where id = 1;