-- ============================================================
-- بوت المخزن — سكيما قاعدة البيانات
-- كل الجداول محمية بـ RLS بدون أي سياسة (منع كامل للوصول المباشر)
-- كل الوصول بيعدي من دوال SECURITY DEFINER بتتحقق من الجلسة والدور
-- ============================================================

create extension if not exists pgcrypto;

-- ---------- الجداول ----------
create table if not exists wh_users (
  id uuid primary key default gen_random_uuid(),
  phone text not null unique,
  name text not null,
  role text not null,
  code_hash text not null,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  constraint wh_users_phone_chk check (phone ~ '^\+[0-9]{8,15}$'),
  constraint wh_users_name_chk check (char_length(name) between 1 and 60),
  constraint wh_users_role_chk check (role in ('owner','accountant','supervisor'))
);

create table if not exists wh_sessions (
  token_hash text primary key,
  user_id uuid not null references wh_users(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  last_seen timestamptz not null default now()
);

create table if not exists wh_login_attempts (
  id bigserial primary key,
  phone text not null,
  ok boolean not null,
  at timestamptz not null default now()
);
create index if not exists wh_login_attempts_phone_at on wh_login_attempts (phone, at desc);

create table if not exists wh_items (
  id serial primary key,
  name text not null unique,
  price numeric(12,2) not null default 0 check (price >= 0),
  price_updated date
);

create table if not exists wh_stock (
  item text primary key,
  opening numeric(12,2) not null default 0 check (opening >= 0),
  used numeric(12,2) not null default 0 check (used >= 0),
  remaining numeric(12,2) not null default 0 check (remaining >= 0)
);

create table if not exists wh_daily (
  day date primary key,
  revenue numeric(14,2) not null default 0 check (revenue >= 0 and revenue <= 100000000),
  operating numeric(14,2) not null default 0 check (operating >= 0 and operating <= 100000000),
  items jsonb not null default '{}'::jsonb,
  created_by uuid references wh_users(id),
  created_at timestamptz not null default now()
);

create table if not exists wh_labor (
  week_start date primary key,
  amount numeric(12,2) not null default 0 check (amount >= 0),
  note text
);

create table if not exists wh_config (
  key text primary key,
  value jsonb not null
);

-- ---------- RLS: قفل كامل ----------
alter table wh_users          enable row level security;
alter table wh_sessions       enable row level security;
alter table wh_login_attempts enable row level security;
alter table wh_items          enable row level security;
alter table wh_stock          enable row level security;
alter table wh_daily          enable row level security;
alter table wh_labor          enable row level security;
alter table wh_config         enable row level security;

-- سحب أي صلاحية مباشرة من anon و authenticated
revoke all on wh_users, wh_sessions, wh_login_attempts, wh_items, wh_stock, wh_daily, wh_labor, wh_config from anon, authenticated;
revoke all on all sequences in schema public from anon, authenticated;

-- ---------- مساعدات ----------
create or replace function wh_norm_phone(p text) returns text
language plpgsql immutable set search_path = public, extensions, pg_temp as $$
declare d text;
begin
  if p is null then return null; end if;
  d := regexp_replace(p, '[^0-9+]', '', 'g');
  d := replace(d, '+', '');
  if d = '' then return null; end if;
  if left(d, 2) = '00' then d := substr(d, 3); end if;
  if left(d, 1) = '0' then d := '20' || substr(d, 2); end if;
  if left(d, 2) <> '20' and length(d) = 10 then d := '20' || d; end if;
  return '+' || d;
end $$;

create or replace function wh_week_start(p date) returns date
language sql immutable as $$
  select p - (((extract(dow from p)::int + 1) % 7))::int
$$;

create or replace function wh_auth(p_token text) returns wh_users
language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; h text;
begin
  if p_token is null or length(p_token) < 32 or length(p_token) > 200 then
    raise exception 'unauthorized' using errcode = '28000';
  end if;
  h := encode(digest(p_token, 'sha256'), 'hex');
  select us.* into u
    from wh_sessions s join wh_users us on us.id = s.user_id
   where s.token_hash = h and s.expires_at > now() and us.active;
  if u.id is null then
    raise exception 'unauthorized' using errcode = '28000';
  end if;
  update wh_sessions set last_seen = now() where token_hash = h;
  return u;
end $$;

create or replace function wh_require(p_user wh_users, p_roles text[]) returns void
language plpgsql immutable set search_path = public, extensions, pg_temp as $$
begin
  if p_user.role <> all (p_roles) then
    raise exception 'forbidden' using errcode = '42501';
  end if;
end $$;

-- ---------- المصادقة ----------
create or replace function wh_login(p_phone text, p_code text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare
  ph text; u wh_users; fails int; tok text;
begin
  if p_code is null or length(p_code) < 4 or length(p_code) > 40 then
    return jsonb_build_object('error', 'bad_credentials');
  end if;
  ph := wh_norm_phone(p_phone);
  if ph is null or ph !~ '^\+[0-9]{8,15}$' then
    return jsonb_build_object('error', 'bad_credentials');
  end if;

  select count(*) into fails from wh_login_attempts
   where phone = ph and ok = false and at > now() - interval '15 minutes';
  if fails >= 5 then
    insert into wh_login_attempts(phone, ok) values (ph, false);
    return jsonb_build_object('error', 'too_many_attempts');
  end if;

  select * into u from wh_users where phone = ph and active;
  if u.id is null or u.code_hash <> crypt(p_code, u.code_hash) then
    insert into wh_login_attempts(phone, ok) values (ph, false);
    return jsonb_build_object('error', 'bad_credentials');
  end if;

  insert into wh_login_attempts(phone, ok) values (ph, true);

  tok := encode(gen_random_bytes(32), 'hex');
  insert into wh_sessions(token_hash, user_id, expires_at)
  values (encode(digest(tok, 'sha256'), 'hex'), u.id, now() + interval '365 days');

  delete from wh_sessions where expires_at < now();

  return jsonb_build_object('token', tok, 'name', u.name, 'phone', u.phone, 'role', u.role);
end $$;

create or replace function wh_me(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users;
begin
  u := wh_auth(p_token);
  return jsonb_build_object('name', u.name, 'phone', u.phone, 'role', u.role);
end $$;

create or replace function wh_logout(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
begin
  if p_token is not null then
    delete from wh_sessions where token_hash = encode(digest(p_token, 'sha256'), 'hex');
  end if;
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
  if p_new is null or p_new !~ '^[0-9]{6,8}$' then
    return jsonb_build_object('error', 'weak_code');
  end if;
  update wh_users set code_hash = crypt(p_new, gen_salt('bf', 10)) where id = u.id;
  delete from wh_sessions where user_id = u.id
     and token_hash <> encode(digest(p_token, 'sha256'), 'hex');
  return jsonb_build_object('ok', true);
end $$;

-- ---------- التقارير ----------
create or replace function wh_report(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare
  u wh_users; d date; out_month jsonb; out_week jsonb; ser jsonb; low jsonb;
  m_rev numeric; m_op numeric; m_lab numeric; m_mat numeric;
  w_rev numeric; w_op numeric; w_lab numeric; w_mat numeric; wstart date;
  prev_rev numeric; prev_op numeric; prev_lab numeric; prev_mat numeric;
  prev_net numeric; cur_net numeric;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner','accountant']);
  d := current_date;
  wstart := wh_week_start(d);

  select coalesce(sum(revenue),0), coalesce(sum(operating),0)
    into m_rev, m_op from wh_daily where day >= date_trunc('month', d)::date;

  select coalesce(sum(revenue),0), coalesce(sum(operating),0)
    into prev_rev, prev_op
    from wh_daily
   where day >= (date_trunc('month', d) - interval '1 month')::date
     and day < date_trunc('month', d)::date;

  select coalesce(sum(amount),0) into m_lab from wh_labor where week_start >= date_trunc('month', d)::date;
  select coalesce(sum(amount),0) into prev_lab from wh_labor
   where week_start >= (date_trunc('month', d) - interval '1 month')::date
     and week_start < date_trunc('month', d)::date;

  select coalesce(sum((e.value)::numeric * i.price), 0) into m_mat
    from wh_daily dl, jsonb_each_text(dl.items) e
    join wh_items i on i.name = e.key
   where dl.day >= date_trunc('month', d)::date;

  select coalesce(sum((e.value)::numeric * i.price), 0) into prev_mat
    from wh_daily dl, jsonb_each_text(dl.items) e
    join wh_items i on i.name = e.key
   where dl.day >= (date_trunc('month', d) - interval '1 month')::date
     and dl.day < date_trunc('month', d)::date;

  select coalesce(sum(revenue),0), coalesce(sum(operating),0)
    into w_rev, w_op from wh_daily where day >= wstart;
  select coalesce(sum(amount),0) into w_lab from wh_labor where week_start = wstart;
  select coalesce(sum((e.value)::numeric * i.price), 0) into w_mat
    from wh_daily dl, jsonb_each_text(dl.items) e
    join wh_items i on i.name = e.key
   where dl.day >= wstart;

  cur_net := m_rev - (m_op + m_lab + m_mat);
  prev_net := prev_rev - (prev_op + prev_lab + prev_mat);

  out_month := jsonb_build_object(
    'revenue', round(m_rev, 2),
    'cost', round(m_op + m_lab + m_mat, 2),
    'net', round(cur_net, 2),
    'prev_net', round(prev_net, 2),
    'delta_pct', case when prev_net <> 0 then round(((cur_net - prev_net) / abs(prev_net)) * 100, 1) else null end
  );

  out_week := jsonb_build_object(
    'start', wstart,
    'revenue', round(w_rev, 2),
    'materials', round(w_mat, 2),
    'operating', round(w_op, 2),
    'labor', round(w_lab, 2),
    'net', round(w_rev - (w_mat + w_op + w_lab), 2)
  );

  select coalesce(jsonb_agg(jsonb_build_object(
           'day', s.day, 'revenue', coalesce(x.revenue,0), 'operating', coalesce(x.operating,0),
           'net', coalesce(x.revenue,0) - coalesce(x.operating,0)) order by s.day), '[]'::jsonb)
    into ser
    from generate_series(d - 6, d, interval '1 day') s(day)
    left join wh_daily x on x.day = s.day::date;

  select coalesce(jsonb_agg(jsonb_build_object('item', item, 'remaining', remaining, 'opening', opening) order by remaining), '[]'::jsonb)
    into low from wh_stock where remaining <= 1;

  return jsonb_build_object(
    'month', out_month,
    'week', out_week,
    'series', ser,
    'low_stock', low,
    'last_entry', (select max(day) from wh_daily)
  );
end $$;

create or replace function wh_stock_view(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; rows jsonb;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner','accountant']);
  select coalesce(jsonb_agg(jsonb_build_object(
            'item', s.item, 'opening', s.opening, 'used', s.used, 'remaining', s.remaining,
            'price', coalesce(i.price,0), 'value', round(s.remaining * coalesce(i.price,0), 2)) order by s.item), '[]'::jsonb)
    into rows
    from wh_stock s left join wh_items i on i.name = s.item;
  return jsonb_build_object('items', rows,
    'total_remaining', (select coalesce(sum(remaining),0) from wh_stock),
    'total_value', (select coalesce(round(sum(s.remaining * coalesce(i.price,0)),2),0)
                      from wh_stock s left join wh_items i on i.name = s.item));
end $$;

create or replace function wh_overview(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; t wh_daily; rows jsonb;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner','accountant','supervisor']);
  select * into t from wh_daily where day = current_date;
  select coalesce(jsonb_agg(jsonb_build_object('day', day, 'revenue', revenue, 'operating', operating, 'items', items) order by day desc), '[]'::jsonb)
    into rows from (select * from wh_daily order by day desc limit 5) q;
  return jsonb_build_object(
    'today', case when t.day is null then null else jsonb_build_object(
        'day', t.day, 'revenue', t.revenue, 'operating', t.operating, 'items', t.items,
        'net', t.revenue - t.operating) end,
    'recent', rows,
    'low_stock', (select coalesce(jsonb_agg(jsonb_build_object('item', item, 'remaining', remaining) order by remaining), '[]'::jsonb)
                    from wh_stock where remaining <= 1),
    'items', (select coalesce(jsonb_agg(jsonb_build_object('name', item, 'remaining', remaining) order by item), '[]'::jsonb) from wh_stock)
  );
end $$;

create or replace function wh_log_daily(p_token text, p_day date, p_revenue numeric, p_operating numeric, p_items jsonb)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; k text; v numeric; it wh_stock; old_items jsonb; delta numeric;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner','supervisor']);

  if p_day is null or p_day > current_date + 1 or p_day < current_date - 90 then
    return jsonb_build_object('error', 'bad_date');
  end if;
  if p_revenue is null or p_revenue < 0 or p_revenue > 100000000 then
    return jsonb_build_object('error', 'bad_revenue');
  end if;
  if p_operating is null or p_operating < 0 or p_operating > 100000000 then
    return jsonb_build_object('error', 'bad_operating');
  end if;
  if p_items is null or jsonb_typeof(p_items) <> 'object' then
    return jsonb_build_object('error', 'bad_items');
  end if;
  if (select count(*) from jsonb_object_keys(p_items)) > 30 then
    return jsonb_build_object('error', 'bad_items');
  end if;

  -- تحقق من كل صنف وكميته
  for k, v in select key, value::text::numeric from jsonb_each_text(p_items) loop
    if v is null or v < 0 or v > 1000 or v <> round(v) then
      return jsonb_build_object('error', 'bad_qty', 'item', k);
    end if;
    select * into it from wh_stock where item = k;
    if it.item is null then
      return jsonb_build_object('error', 'unknown_item', 'item', k);
    end if;
    if v > it.remaining then
      return jsonb_build_object('error', 'not_enough', 'item', k, 'remaining', it.remaining);
    end if;
  end loop;

  select coalesce(items, '{}'::jsonb) into old_items from wh_daily where day = p_day;
  old_items := coalesce(old_items, '{}'::jsonb);

  insert into wh_daily(day, revenue, operating, items, created_by)
  values (p_day, p_revenue, p_operating, p_items, u.id)
  on conflict (day) do update set revenue = excluded.revenue, operating = excluded.operating,
    items = excluded.items, created_by = excluded.created_by;

  -- خصم الفرق بس من المخزون (عشان لو السطر اتعدل مش يتخصم مرتين)
  for k, v in select key, value::text::numeric from jsonb_each_text(p_items) loop
    delta := v - coalesce((old_items->>k)::numeric, 0);
    if delta <> 0 then
      update wh_stock set used = greatest(used + delta, 0),
                          remaining = greatest(opening - greatest(used + delta, 0), 0)
       where item = k;
    end if;
  end loop;
  for k, v in select key, value::text::numeric from jsonb_each_text(old_items) loop
    if not p_items ? k then
      update wh_stock set used = greatest(used - v, 0),
                          remaining = greatest(opening - greatest(used - v, 0), 0)
       where item = k;
    end if;
  end loop;

  return jsonb_build_object('ok', true, 'day', p_day,
    'stock', (select coalesce(jsonb_agg(jsonb_build_object('item', item, 'remaining', remaining) order by item), '[]'::jsonb) from wh_stock));
end $$;

-- ---------- المستخدمين (صاحب الورشة بس) ----------
create or replace function wh_users_list(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  return jsonb_build_object('users', (select coalesce(jsonb_agg(jsonb_build_object(
      'phone', phone, 'name', name, 'role', role, 'active', active, 'created_at', created_at) order by created_at), '[]'::jsonb) from wh_users));
end $$;

create or replace function wh_user_add(p_token text, p_phone text, p_name text, p_role text, p_code text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; ph text;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  ph := wh_norm_phone(p_phone);
  if ph is null or ph !~ '^\+[0-9]{8,15}$' then return jsonb_build_object('error','bad_phone'); end if;
  if p_name is null or char_length(trim(p_name)) < 1 or char_length(p_name) > 60 then return jsonb_build_object('error','bad_name'); end if;
  if p_role is null or p_role not in ('owner','accountant','supervisor') then return jsonb_build_object('error','bad_role'); end if;
  if p_code is null or p_code !~ '^[0-9]{6,8}$' then return jsonb_build_object('error','weak_code'); end if;
  if exists (select 1 from wh_users where phone = ph) then return jsonb_build_object('error','exists'); end if;
  insert into wh_users(phone, name, role, code_hash) values (ph, trim(p_name), p_role, crypt(p_code, gen_salt('bf', 10)));
  return jsonb_build_object('ok', true, 'phone', ph);
end $$;

create or replace function wh_user_update(p_token text, p_phone text, p_active boolean, p_role text, p_name text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; ph text;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  ph := wh_norm_phone(p_phone);
  if ph is null then return jsonb_build_object('error','bad_phone'); end if;
  if p_role is not null and p_role not in ('owner','accountant','supervisor') then return jsonb_build_object('error','bad_role'); end if;
  if p_name is not null and (char_length(trim(p_name)) < 1 or char_length(p_name) > 60) then return jsonb_build_object('error','bad_name'); end if;
  if p_active = false and ph = u.phone then return jsonb_build_object('error','cannot_disable_self'); end if;
  update wh_users set
    active = coalesce(p_active, active),
    role = coalesce(p_role, role),
    name = coalesce(trim(p_name), name)
   where phone = ph;
  if not found then return jsonb_build_object('error','not_found'); end if;
  if coalesce(p_active, true) = false then delete from wh_sessions where user_id = (select id from wh_users where phone = ph); end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function wh_user_code(p_token text, p_phone text, p_code text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; ph text; uid uuid;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  ph := wh_norm_phone(p_phone);
  if p_code is null or p_code !~ '^[0-9]{6,8}$' then return jsonb_build_object('error','weak_code'); end if;
  select id into uid from wh_users where phone = ph;
  if uid is null then return jsonb_build_object('error','not_found'); end if;
  update wh_users set code_hash = crypt(p_code, gen_salt('bf', 10)) where id = uid;
  delete from wh_sessions where user_id = uid;
  return jsonb_build_object('ok', true);
end $$;

-- ---------- الإعدادات ----------
create or replace function wh_settings(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  return jsonb_build_object(
    'config', (select coalesce(jsonb_object_agg(key, value), '{}'::jsonb) from wh_config),
    'items', (select coalesce(jsonb_agg(jsonb_build_object('name', name, 'price', price, 'updated', price_updated) order by id), '[]'::jsonb) from wh_items),
    'users_count', (select count(*) from wh_users),
    'last_sync', (select value from wh_config where key = 'last_sync')
  );
end $$;

create or replace function wh_config_set(p_token text, p_key text, p_value jsonb)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  if p_key not in ('daily_report','weekly_report','monthly_report','alert_low_stock') then
    return jsonb_build_object('error','bad_key');
  end if;
  insert into wh_config(key, value) values (p_key, p_value)
  on conflict (key) do update set value = excluded.value;
  return jsonb_build_object('ok', true);
end $$;

create or replace function wh_price_set(p_token text, p_name text, p_price numeric)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  if p_price is null or p_price < 0 or p_price > 1000000 then return jsonb_build_object('error','bad_price'); end if;
  update wh_items set price = p_price, price_updated = current_date where name = p_name;
  if not found then return jsonb_build_object('error','not_found'); end if;
  return jsonb_build_object('ok', true);
end $$;

-- ---------- الصلاحيات على الدوال ----------
do $$
declare f record;
begin
  for f in
    select p.oid::regprocedure as sig from pg_proc p join pg_namespace n on n.oid = p.pronamespace
     where n.nspname = 'public' and p.proname like 'wh\_%'
  loop
    execute format('revoke all on function %s from public, anon, authenticated', f.sig);
  end loop;
end $$;

grant execute on function wh_login(text, text)            to anon;
grant execute on function wh_me(text)                     to anon;
grant execute on function wh_logout(text)                 to anon;
grant execute on function wh_change_code(text, text, text) to anon;
grant execute on function wh_report(text)                 to anon;
grant execute on function wh_stock_view(text)             to anon;
grant execute on function wh_overview(text)               to anon;
grant execute on function wh_log_daily(text, date, numeric, numeric, jsonb) to anon;
grant execute on function wh_users_list(text)             to anon;
grant execute on function wh_user_add(text, text, text, text, text) to anon;
grant execute on function wh_user_update(text, text, boolean, text, text) to anon;
grant execute on function wh_user_code(text, text, text)  to anon;
grant execute on function wh_settings(text)               to anon;
grant execute on function wh_config_set(text, text, jsonb) to anon;
grant execute on function wh_price_set(text, text, numeric) to anon;

notify pgrst, 'reload schema';
