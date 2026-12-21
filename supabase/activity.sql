-- ---------- list activity ----------
-- A running record of changes to each list. Everyone on the list (followers included) can read it;
-- the list's owner can hide any entry from everyone else, or delete it.
create table if not exists public.activity (
  id bigint generated always as identity primary key,
  list_id text not null references public.lists (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  body text not null check (char_length(body) between 1 and 200),
  hidden boolean not null default false,
  created_at timestamptz not null default now()
);
create index if not exists activity_list_idx on public.activity (list_id, id desc);
alter table public.activity enable row level security;

create or replace function public.owns_list(p_list text) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from lists where id = p_list and owner = auth.uid());
$$;

drop policy if exists "people on the list read its activity" on public.activity;
create policy "people on the list read its activity" on public.activity for select to authenticated using (
  exists (select 1 from public.list_members m where m.list_id = activity.list_id and m.user_id = auth.uid())
  and (not hidden or public.owns_list(list_id)));

revoke all on public.activity from anon, authenticated;
grant select on public.activity to authenticated;

create or replace function public.log_activity(p_list text, p_body text) returns void
language plpgsql security definer set search_path = public as $$
declare b text := left(btrim(coalesce(p_body, '')), 200); last_id bigint;
begin
  if not can_edit(p_list) then raise exception 'not allowed to change this list'; end if;
  if b = '' then return; end if;
  if (select count(*) from activity where user_id = auth.uid() and created_at > now() - interval '1 minute') >= 60 then return; end if;
  -- The same change made again within ten minutes (a note being typed, say) moves the entry up instead of adding another.
  select id into last_id from activity where list_id = p_list and user_id = auth.uid() and body = b and created_at > now() - interval '10 minutes' order by id desc limit 1;
  if last_id is not null then
    delete from activity where id = last_id;
  end if;
  insert into activity (list_id, user_id, body) values (p_list, auth.uid(), b);
  delete from activity where list_id = p_list and id < (select min(id) from (select id from activity where list_id = p_list order by id desc limit 300) t);
end $$;

create or replace function public.set_activity_hidden(p_id bigint, p_hidden boolean) returns void
language plpgsql security definer set search_path = public as $$
begin
  update activity set hidden = coalesce(p_hidden, false) where id = p_id and owns_list(list_id);
end $$;

create or replace function public.delete_activity(p_id bigint) returns void
language plpgsql security definer set search_path = public as $$
begin
  delete from activity where id = p_id and owns_list(list_id);
end $$;

revoke all on function public.owns_list(text), public.log_activity(text, text), public.set_activity_hidden(bigint, boolean), public.delete_activity(bigint) from public, anon;
grant execute on function public.owns_list(text), public.log_activity(text, text), public.set_activity_hidden(bigint, boolean), public.delete_activity(bigint) to authenticated;

do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime')
     and not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'activity') then
    alter publication supabase_realtime add table public.activity;
  end if;
end $$;
