create table if not exists public.shared_budgets (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users (id) on delete cascade,
  name text not null check (char_length(name) between 1 and 80),
  invite_code text not null unique,
  created_at timestamptz not null default now()
);

create table if not exists public.shared_budget_members (
  budget_id uuid not null references public.shared_budgets (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  role text not null check (role in ('owner', 'editor')),
  joined_at timestamptz not null default now(),
  primary key (budget_id, user_id)
);

create table if not exists public.shared_budget_data (
  budget_id uuid primary key references public.shared_budgets (id) on delete cascade,
  payload jsonb not null check (jsonb_typeof(payload) = 'object'),
  revision bigint not null default 1 check (revision > 0),
  updated_at timestamptz not null default now()
);

alter table public.shared_budgets enable row level security;
alter table public.shared_budget_members enable row level security;
alter table public.shared_budget_data enable row level security;

create or replace function public.is_shared_budget_member(p_budget_id uuid)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public, pg_temp
as $$
  select exists (
    select 1
    from public.shared_budget_members
    where budget_id = p_budget_id
      and user_id = auth.uid()
  );
$$;

revoke all on function public.is_shared_budget_member(uuid) from public;
revoke all on function public.is_shared_budget_member(uuid) from anon, authenticated;
grant execute on function public.is_shared_budget_member(uuid) to authenticated;

drop policy if exists "Members can read shared budgets" on public.shared_budgets;
create policy "Members can read shared budgets"
  on public.shared_budgets for select to authenticated
  using (public.is_shared_budget_member(id));

drop policy if exists "Members can read shared budget membership" on public.shared_budget_members;
create policy "Members can read shared budget membership"
  on public.shared_budget_members for select to authenticated
  using (public.is_shared_budget_member(budget_id));

drop policy if exists "Members can read shared budget data" on public.shared_budget_data;
create policy "Members can read shared budget data"
  on public.shared_budget_data for select to authenticated
  using (public.is_shared_budget_member(budget_id));

revoke all on public.shared_budgets, public.shared_budget_members, public.shared_budget_data from anon, authenticated;
grant select on public.shared_budgets, public.shared_budget_members, public.shared_budget_data to authenticated;

create or replace function public.create_shared_budget(
  p_name text,
  p_payload jsonb,
  p_invite_code text
)
returns table (budget_id uuid, invite_code text)
language plpgsql
security definer
set search_path = pg_catalog, public, pg_temp
as $$
declare
  v_budget_id uuid;
begin
  if auth.uid() is null then
    raise exception 'Sign in before creating a shared budget.' using errcode = '42501';
  end if;
  if p_name is null or char_length(trim(p_name)) not between 1 and 80 then
    raise exception 'Budget name must be between 1 and 80 characters.' using errcode = '22023';
  end if;
  if p_invite_code is null or char_length(p_invite_code) not between 32 and 80 then
    raise exception 'Invalid invite code.' using errcode = '22023';
  end if;
  if p_payload is null or jsonb_typeof(p_payload) <> 'object'
     or octet_length(p_payload::text) > 1000000 then
    raise exception 'Budget data is invalid or too large.' using errcode = '22023';
  end if;

  insert into public.shared_budgets (owner_id, name, invite_code)
  values (auth.uid(), trim(p_name), p_invite_code)
  returning id into v_budget_id;

  insert into public.shared_budget_members (budget_id, user_id, role)
  values (v_budget_id, auth.uid(), 'owner');

  insert into public.shared_budget_data (budget_id, payload)
  values (v_budget_id, p_payload);

  return query select v_budget_id, p_invite_code;
end;
$$;

create or replace function public.join_shared_budget(p_invite_code text)
returns uuid
language plpgsql
security definer
set search_path = pg_catalog, public, pg_temp
as $$
declare
  v_budget_id uuid;
begin
  if auth.uid() is null then
    raise exception 'Sign in before joining a shared budget.' using errcode = '42501';
  end if;
  if p_invite_code is null or char_length(p_invite_code) not between 32 and 80 then
    raise exception 'Invalid invite code.' using errcode = '22023';
  end if;

  select id into v_budget_id
  from public.shared_budgets
  where invite_code = p_invite_code;

  if v_budget_id is null then
    raise exception 'That invite code was not found.' using errcode = 'P0002';
  end if;

  insert into public.shared_budget_members (budget_id, user_id, role)
  values (v_budget_id, auth.uid(), 'editor')
  on conflict (budget_id, user_id) do nothing;

  return v_budget_id;
end;
$$;

create or replace function public.save_shared_budget_state(
  p_budget_id uuid,
  p_payload jsonb,
  p_expected_revision bigint
)
returns bigint
language plpgsql
security definer
set search_path = pg_catalog, public, pg_temp
as $$
declare
  v_revision bigint;
begin
  if auth.uid() is null or not public.is_shared_budget_member(p_budget_id) then
    raise exception 'You do not have access to this shared budget.' using errcode = '42501';
  end if;
  if p_payload is null or jsonb_typeof(p_payload) <> 'object'
     or octet_length(p_payload::text) > 1000000 then
    raise exception 'Budget data is invalid or too large.' using errcode = '22023';
  end if;

  update public.shared_budget_data
  set payload = p_payload,
      revision = revision + 1,
      updated_at = now()
  where budget_id = p_budget_id
    and revision = p_expected_revision
  returning revision into v_revision;

  if v_revision is null then
    raise exception 'This budget changed on another device. Reload the shared version before saving.' using errcode = '40001';
  end if;

  return v_revision;
end;
$$;

create or replace function public.rotate_shared_budget_invite(
  p_budget_id uuid,
  p_invite_code text
)
returns text
language plpgsql
security definer
set search_path = pg_catalog, public, pg_temp
as $$
declare
  v_owner_id uuid;
begin
  if auth.uid() is null then
    raise exception 'Sign in before changing an invite code.' using errcode = '42501';
  end if;
  if p_invite_code is null or char_length(p_invite_code) not between 32 and 80 then
    raise exception 'Invalid invite code.' using errcode = '22023';
  end if;

  select owner_id into v_owner_id
  from public.shared_budgets
  where id = p_budget_id;

  if v_owner_id is distinct from auth.uid() then
    raise exception 'Only the budget owner can change its invite code.' using errcode = '42501';
  end if;

  update public.shared_budgets
  set invite_code = p_invite_code
  where id = p_budget_id;

  return p_invite_code;
end;
$$;

revoke all on function public.create_shared_budget(text, jsonb, text) from public;
revoke all on function public.join_shared_budget(text) from public;
revoke all on function public.save_shared_budget_state(uuid, jsonb, bigint) from public;
revoke all on function public.rotate_shared_budget_invite(uuid, text) from public;
revoke all on function public.create_shared_budget(text, jsonb, text) from anon, authenticated;
revoke all on function public.join_shared_budget(text) from anon, authenticated;
revoke all on function public.save_shared_budget_state(uuid, jsonb, bigint) from anon, authenticated;
revoke all on function public.rotate_shared_budget_invite(uuid, text) from anon, authenticated;
grant execute on function public.create_shared_budget(text, jsonb, text) to authenticated;
grant execute on function public.join_shared_budget(text) to authenticated;
grant execute on function public.save_shared_budget_state(uuid, jsonb, bigint) to authenticated;
grant execute on function public.rotate_shared_budget_invite(uuid, text) to authenticated;
