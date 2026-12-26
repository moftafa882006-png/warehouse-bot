-- الدخول بيوزر بدل رقم الموبايل
alter table wh_users add column if not exists username text;

update wh_users set username = case role
  when 'owner' then 'dev'
  when 'accountant' then 'acc'
  when 'supervisor' then 'sup'
  else 'user_' || substr(replace(id::text,'-',''),1,8) end
where username is null;

alter table wh_users alter column username set not null;
alter table wh_users alter column phone drop not null;

do $$ begin
  alter table wh_users add constraint wh_users_username_key unique (username);
exception when duplicate_object or duplicate_table then null; end $$;

do $$ begin
  alter table wh_users add constraint wh_users_username_chk check (username ~ '^[a-z0-9_]{3,30}$');
exception when duplicate_object then null; end $$;

-- عدّاد المحاولات بقى على اليوزر
drop table if exists wh_login_attempts;
create table wh_login_attempts (
  id bigserial primary key,
  ident text not null,
  ok boolean not null,
  at timestamptz not null default now()
);
create index if not exists wh_login_attempts_ident_at on wh_login_attempts (ident, at desc);
alter table wh_login_attempts enable row level security;
revoke all on wh_login_attempts from anon, authenticated;
revoke all on sequence wh_login_attempts_id_seq from anon, authenticated;

drop function if exists wh_login(text, text);
create or replace function wh_login(p_username text, p_code text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; fails int; tok text; uname text;
begin
  uname := lower(trim(coalesce(p_username, '')));
  if p_code is null or length(p_code) < 4 or length(p_code) > 40 then
    return jsonb_build_object('error', 'bad_credentials');
  end if;
  if uname !~ '^[a-z0-9_]{3,30}$' then
    return jsonb_build_object('error', 'bad_credentials');
  end if;

  select count(*) into fails from wh_login_attempts
   where ident = uname and ok = false and at > now() - interval '15 minutes';
  if fails >= 5 then
    insert into wh_login_attempts(ident, ok) values (uname, false);
    return jsonb_build_object('error', 'too_many_attempts');
  end if;

  select * into u from wh_users where username = uname and active;
  if u.id is null or u.code_hash <> crypt(p_code, u.code_hash) then
    insert into wh_login_attempts(ident, ok) values (uname, false);
    return jsonb_build_object('error', 'bad_credentials');
  end if;

  insert into wh_login_attempts(ident, ok) values (uname, true);
  tok := encode(gen_random_bytes(32), 'hex');
  insert into wh_sessions(token_hash, user_id, expires_at)
  values (encode(digest(tok, 'sha256'), 'hex'), u.id, now() + interval '365 days');
  delete from wh_sessions where expires_at < now();

  return jsonb_build_object('token', tok, 'name', u.name, 'username', u.username, 'role', u.role);
end $$;

create or replace function wh_me(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users;
begin
  u := wh_auth(p_token);
  return jsonb_build_object('name', u.name, 'username', u.username, 'role', u.role);
end $$;

create or replace function wh_users_list(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  return jsonb_build_object('users', (select coalesce(jsonb_agg(jsonb_build_object(
      'username', username, 'name', name, 'role', role, 'active', active, 'created_at', created_at)
      order by created_at), '[]'::jsonb) from wh_users));
end $$;

drop function if exists wh_user_add(text, text, text, text, text);
create or replace function wh_user_add(p_token text, p_username text, p_name text, p_role text, p_code text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; uname text;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  uname := lower(trim(coalesce(p_username, '')));
  if uname !~ '^[a-z0-9_]{3,30}$' then return jsonb_build_object('error','bad_username'); end if;
  if p_name is null or char_length(trim(p_name)) < 1 or char_length(p_name) > 60 then return jsonb_build_object('error','bad_name'); end if;
  if p_role is null or p_role not in ('owner','accountant','supervisor') then return jsonb_build_object('error','bad_role'); end if;
  if p_code is null or p_code !~ '^[0-9]{6,8}$' then return jsonb_build_object('error','weak_code'); end if;
  if exists (select 1 from wh_users where username = uname) then return jsonb_build_object('error','exists'); end if;
  insert into wh_users(username, name, role, code_hash) values (uname, trim(p_name), p_role, crypt(p_code, gen_salt('bf', 10)));
  return jsonb_build_object('ok', true, 'username', uname);
end $$;

create or replace function wh_user_rename(p_token text, p_username text, p_new_username text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; uname text; nname text;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  uname := lower(trim(coalesce(p_username, '')));
  nname := lower(trim(coalesce(p_new_username, '')));
  if nname !~ '^[a-z0-9_]{3,30}$' then return jsonb_build_object('error','bad_username'); end if;
  if not exists (select 1 from wh_users where username = uname) then return jsonb_build_object('error','not_found'); end if;
  if exists (select 1 from wh_users where username = nname) then return jsonb_build_object('error','exists'); end if;
  update wh_users set username = nname where username = uname;
  return jsonb_build_object('ok', true, 'username', nname);
end $$;

drop function if exists wh_user_update(text, text, boolean, text, text);
create or replace function wh_user_update(p_token text, p_username text, p_active boolean, p_role text, p_name text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; uname text; uid uuid;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  uname := lower(trim(coalesce(p_username, '')));
  if p_role is not null and p_role not in ('owner','accountant','supervisor') then return jsonb_build_object('error','bad_role'); end if;
  if p_name is not null and (char_length(trim(p_name)) < 1 or char_length(p_name) > 60) then return jsonb_build_object('error','bad_name'); end if;
  if p_active = false and uname = u.username then return jsonb_build_object('error','cannot_disable_self'); end if;
  select id into uid from wh_users where username = uname;
  if uid is null then return jsonb_build_object('error','not_found'); end if;
  update wh_users set active = coalesce(p_active, active), role = coalesce(p_role, role), name = coalesce(trim(p_name), name)
   where id = uid;
  if p_active = false then delete from wh_sessions where user_id = uid; end if;
  return jsonb_build_object('ok', true);
end $$;

drop function if exists wh_user_code(text, text, text);
create or replace function wh_user_code(p_token text, p_username text, p_code text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; uname text; uid uuid;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  uname := lower(trim(coalesce(p_username, '')));
  if p_code is null or p_code !~ '^[0-9]{6,8}$' then return jsonb_build_object('error','weak_code'); end if;
  select id into uid from wh_users where username = uname;
  if uid is null then return jsonb_build_object('error','not_found'); end if;
  update wh_users set code_hash = crypt(p_code, gen_salt('bf', 10)) where id = uid;
  delete from wh_sessions where user_id = uid;
  return jsonb_build_object('ok', true);
end $$;

do $$
declare f record;
begin
  for f in select p.oid::regprocedure as sig from pg_proc p join pg_namespace n on n.oid = p.pronamespace
     where n.nspname = 'public' and p.proname like 'wh\_%'
  loop
    execute format('revoke all on function %s from public, anon, authenticated', f.sig);
  end loop;
end $$;

grant execute on function wh_login(text, text) to anon;
grant execute on function wh_me(text) to anon;
grant execute on function wh_logout(text) to anon;
grant execute on function wh_change_code(text, text, text) to anon;
grant execute on function wh_report(text) to anon;
grant execute on function wh_stock_view(text) to anon;
grant execute on function wh_overview(text) to anon;
grant execute on function wh_log_daily(text, text, text, text, jsonb) to anon;
grant execute on function wh_log_screen(text) to anon;
grant execute on function wh_users_list(text) to anon;
grant execute on function wh_user_add(text, text, text, text, text) to anon;
grant execute on function wh_user_rename(text, text, text) to anon;
grant execute on function wh_user_update(text, text, boolean, text, text) to anon;
grant execute on function wh_user_code(text, text, text) to anon;
grant execute on function wh_settings(text) to anon;
grant execute on function wh_config_set(text, text, jsonb) to anon;
grant execute on function wh_price_set(text, text, text) to anon;
grant execute on function wh_sheet_sync(text) to anon;

notify pgrst, 'reload schema';
