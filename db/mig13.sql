-- الباسورد بدل الكود: حروف وأرقام ورموز، ٦ خانات على الأقل (bcrypt بياخد لحد ٧٢ بايت)
create or replace function wh_login(p_username text, p_code text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; fails int; tok text; uname text;
begin
  uname := lower(trim(coalesce(p_username, '')));
  if p_code is null or length(p_code) < 1 or length(p_code) > 72 then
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
  if p_code is null or length(p_code) < 6 or length(p_code) > 72 then return jsonb_build_object('error','weak_password'); end if;
  if exists (select 1 from wh_users where username = uname) then return jsonb_build_object('error','exists'); end if;
  insert into wh_users(username, name, role, code_hash) values (uname, trim(p_name), p_role, crypt(p_code, gen_salt('bf', 10)));
  return jsonb_build_object('ok', true, 'username', uname);
end $$;

create or replace function wh_user_code(p_token text, p_username text, p_code text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; uname text; uid uuid;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  uname := lower(trim(coalesce(p_username, '')));
  if p_code is null or length(p_code) < 6 or length(p_code) > 72 then return jsonb_build_object('error','weak_password'); end if;
  select id into uid from wh_users where username = uname;
  if uid is null then return jsonb_build_object('error','not_found'); end if;
  update wh_users set code_hash = crypt(p_code, gen_salt('bf', 10)) where id = uid;
  delete from wh_sessions where user_id = uid;
  return jsonb_build_object('ok', true);
end $$;

create or replace function wh_change_code(p_token text, p_old text, p_new text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users;
begin
  u := wh_auth(p_token);
  if u.code_hash <> crypt(coalesce(p_old,''), u.code_hash) then
    return jsonb_build_object('error', 'bad_code');
  end if;
  if p_new is null or length(p_new) < 6 or length(p_new) > 72 then
    return jsonb_build_object('error', 'weak_password');
  end if;
  update wh_users set code_hash = crypt(p_new, gen_salt('bf', 10)) where id = u.id;
  delete from wh_sessions where user_id = u.id
     and token_hash <> encode(digest(p_token, 'sha256'), 'hex');
  return jsonb_build_object('ok', true);
end $$;

revoke all on function wh_login(text, text) from public, anon, authenticated;
revoke all on function wh_user_add(text, text, text, text, text) from public, anon, authenticated;
revoke all on function wh_user_code(text, text, text) from public, anon, authenticated;
revoke all on function wh_change_code(text, text, text) from public, anon, authenticated;
grant execute on function wh_login(text, text) to anon;
grant execute on function wh_user_add(text, text, text, text, text) to anon;
grant execute on function wh_user_code(text, text, text) to anon;
grant execute on function wh_change_code(text, text, text) to anon;
notify pgrst, 'reload schema';
