-- mig14: أنواع براميل قابلة للتعريف + الأسعار بالكيلو
-- البرميل/البرنيكة بقوا أنواع ليها وزن، والصنف بيختار نوعه، والسعر بقى للكيلو.

-- ---------- جدول الأنواع ----------
create table if not exists wh_barrel_types (
  id serial primary key,
  name text not null unique,
  weight_kg numeric(10,2) not null check (weight_kg > 0 and weight_kg <= 100000),
  created_at timestamptz not null default now()
);
alter table wh_barrel_types enable row level security;
revoke all on wh_barrel_types from anon, authenticated;
revoke all on sequence wh_barrel_types_id_seq from anon, authenticated;

insert into wh_barrel_types(name, weight_kg) values ('برميل 150 كجم', 150) on conflict (name) do nothing;
insert into wh_barrel_types(name, weight_kg) values ('برنيكة 24 كجم (تقديري)', 24) on conflict (name) do nothing;

-- ---------- ربط الأصناف بالأنواع ----------
alter table wh_items add column if not exists barrel_type_id int references wh_barrel_types(id);
update wh_items set barrel_type_id = (select id from wh_barrel_types order by id limit 1) where barrel_type_id is null;

-- ---------- تحويل الأسعار القديمة (كانت للبرميل 150 كجم) لسعر الكيلو ----------
do $$
begin
  if not exists (select 1 from wh_config where key = 'mig14_price_per_kg') then
    update wh_items set price = round(price / 150.0, 4) where price > 0;
    insert into wh_config(key, value) values ('mig14_price_per_kg', to_jsonb(now()::text));
  end if;
end $$;

-- ---------- دوال الأنواع ----------
create or replace function wh_types_list(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner','accountant','supervisor']);
  return jsonb_build_object('types', (
    select coalesce(jsonb_agg(jsonb_build_object(
      'id', t.id, 'name', t.name, 'weight_kg', t.weight_kg,
      'items_count', (select count(*) from wh_items i where i.barrel_type_id = t.id)) order by t.id), '[]'::jsonb)
    from wh_barrel_types t));
end $$;

create or replace function wh_type_add(p_token text, p_name text, p_weight numeric)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; nm text;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  nm := trim(coalesce(p_name, ''));
  if char_length(nm) < 1 or char_length(nm) > 40 then return jsonb_build_object('error','bad_name'); end if;
  if p_weight is null or p_weight <= 0 or p_weight > 100000 then return jsonb_build_object('error','bad_weight'); end if;
  if exists (select 1 from wh_barrel_types where name = nm) then return jsonb_build_object('error','exists'); end if;
  insert into wh_barrel_types(name, weight_kg) values (nm, round(p_weight, 2));
  return jsonb_build_object('ok', true, 'name', nm);
end $$;

create or replace function wh_type_update(p_token text, p_id int, p_name text, p_weight numeric)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; nm text;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  nm := trim(coalesce(p_name, ''));
  if char_length(nm) < 1 or char_length(nm) > 40 then return jsonb_build_object('error','bad_name'); end if;
  if p_weight is null or p_weight <= 0 or p_weight > 100000 then return jsonb_build_object('error','bad_weight'); end if;
  if exists (select 1 from wh_barrel_types where name = nm and id <> p_id) then return jsonb_build_object('error','exists'); end if;
  update wh_barrel_types set name = nm, weight_kg = round(p_weight, 2) where id = p_id;
  if not found then return jsonb_build_object('error','not_found'); end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function wh_type_delete(p_token text, p_id int)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; n int; total int;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  select count(*) into n from wh_items where barrel_type_id = p_id;
  if n > 0 then return jsonb_build_object('error','in_use','items', n); end if;
  select count(*) into total from wh_barrel_types;
  if total <= 1 then return jsonb_build_object('error','last_type'); end if;
  delete from wh_barrel_types where id = p_id;
  if not found then return jsonb_build_object('error','not_found'); end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function wh_item_type_set(p_token text, p_name text, p_type_id int)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  if not exists (select 1 from wh_barrel_types where id = p_type_id) then return jsonb_build_object('error','bad_type'); end if;
  update wh_items set barrel_type_id = p_type_id where name = p_name;
  if not found then return jsonb_build_object('error','not_found'); end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function wh_item_add2(p_token text, p_name text, p_opening numeric, p_type_id int)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; nm text; tid int;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  nm := trim(coalesce(p_name, ''));
  if char_length(nm) < 1 or char_length(nm) > 60 then return jsonb_build_object('error','bad_name'); end if;
  if p_opening is null then p_opening := 0; end if;
  if p_opening < 0 or p_opening > 1000000 then return jsonb_build_object('error','bad_opening'); end if;
  if exists (select 1 from wh_items where name = nm) then return jsonb_build_object('error','exists'); end if;
  select id into tid from wh_barrel_types where id = p_type_id;
  if tid is null then select id into tid from wh_barrel_types order by id limit 1; end if;
  insert into wh_items(name, price, barrel_type_id) values (nm, 0, tid);
  insert into wh_stock(item, opening, used, remaining) values (nm, p_opening, 0, p_opening);
  return jsonb_build_object('ok', true, 'name', nm, 'type_id', tid);
end $$;

create or replace function wh_stock_opening_set(p_token text, p_name text, p_opening numeric)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  if p_opening is null or p_opening < 0 or p_opening > 1000000 then return jsonb_build_object('error','bad_opening'); end if;
  update wh_stock set opening = p_opening, remaining = greatest(p_opening - used, 0) where item = p_name;
  if not found then return jsonb_build_object('error','not_found'); end if;
  return jsonb_build_object('ok', true, 'opening', p_opening);
end $$;

-- ---------- شاشة الأصناف (نسخة بالأنواع) ----------
create or replace function wh_items_v2(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner','accountant']);
  return jsonb_build_object(
    'items', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'name', i.name, 'price', i.price, 'opening', coalesce(s.opening,0),
        'used', coalesce(s.used,0), 'remaining', coalesce(s.remaining,0),
        'type_id', i.barrel_type_id, 'type_name', t.name, 'type_weight', coalesce(t.weight_kg,0),
        'weight_kg', round(coalesce(s.remaining,0) * coalesce(t.weight_kg,0), 2),
        'value', round(coalesce(s.remaining,0) * coalesce(t.weight_kg,0) * coalesce(i.price,0), 2)
      ) order by i.id), '[]'::jsonb)
      from wh_items i
      left join wh_stock s on s.item = i.name
      left join wh_barrel_types t on t.id = i.barrel_type_id),
    'types', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'id', t.id, 'name', t.name, 'weight_kg', t.weight_kg,
        'items_count', (select count(*) from wh_items i2 where i2.barrel_type_id = t.id)) order by t.id), '[]'::jsonb)
      from wh_barrel_types t),
    'renames', '[]'::jsonb);
end $$;

-- ---------- شاشة المخزون (نسخة بالأنواع) ----------
create or replace function wh_stock_view2(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; rows jsonb;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner','accountant']);
  select coalesce(jsonb_agg(jsonb_build_object(
            'item', s.item, 'opening', s.opening, 'used', s.used, 'remaining', s.remaining,
            'price', coalesce(i.price,0),
            'type_id', i.barrel_type_id, 'type_name', t.name, 'type_weight', coalesce(t.weight_kg,0),
            'weight_kg', round(s.remaining * coalesce(t.weight_kg,0), 2),
            'value', round(s.remaining * coalesce(t.weight_kg,0) * coalesce(i.price,0), 2)) order by s.item), '[]'::jsonb)
    into rows
    from wh_stock s
    left join wh_items i on i.name = s.item
    left join wh_barrel_types t on t.id = i.barrel_type_id;
  return jsonb_build_object('items', rows,
    'total_remaining', (select coalesce(sum(remaining),0) from wh_stock),
    'total_kg', (select coalesce(round(sum(s.remaining * coalesce(t.weight_kg,0)),2),0)
                   from wh_stock s left join wh_items i on i.name = s.item
                   left join wh_barrel_types t on t.id = i.barrel_type_id),
    'total_value', (select coalesce(round(sum(s.remaining * coalesce(t.weight_kg,0) * coalesce(i.price,0)),2),0)
                      from wh_stock s left join wh_items i on i.name = s.item
                      left join wh_barrel_types t on t.id = i.barrel_type_id),
    'priced_items', (select count(*) from wh_items where price > 0),
    'unpriced_items', (select count(*) from wh_items where price = 0));
end $$;

-- ---------- الإعدادات (نسخة بالأنواع) ----------
create or replace function wh_settings2(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; base jsonb;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  base := wh_settings(p_token);
  return base || jsonb_build_object(
    'items', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'name', i.name, 'price', i.price, 'updated', i.price_updated,
        'type_id', i.barrel_type_id, 'type_name', t.name, 'type_weight', coalesce(t.weight_kg,0),
        'remaining', coalesce(s.remaining,0),
        'weight_kg', round(coalesce(s.remaining,0) * coalesce(t.weight_kg,0), 2),
        'value', round(coalesce(s.remaining,0) * coalesce(t.weight_kg,0) * coalesce(i.price,0), 2)
      ) order by i.id), '[]'::jsonb)
      from wh_items i left join wh_barrel_types t on t.id = i.barrel_type_id
      left join wh_stock s on s.item = i.name),
    'types', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'id', t.id, 'name', t.name, 'weight_kg', t.weight_kg,
        'items_count', (select count(*) from wh_items i2 where i2.barrel_type_id = t.id)) order by t.id), '[]'::jsonb)
      from wh_barrel_types t));
end $$;

-- ---------- التقارير: تكلفة الخامات على الوزن ----------
create or replace function wh_report2(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare
  u wh_users; base jsonb; d date;
  m_old numeric; m_new numeric; w_old numeric; w_new numeric;
  m_cost numeric; m_rev numeric; w_mat numeric; w_rev numeric; w_op numeric; w_lab numeric;
  wstart date;
begin
  u := wh_auth(p_token);
  base := wh_report(p_token);
  d := current_date;
  wstart := wh_week_start(d);

  select coalesce(sum((e.value)::numeric * coalesce(i.price,0)), 0) into m_old
    from wh_daily dl, jsonb_each_text(dl.items) e join wh_items i on i.name = e.key
   where dl.day >= date_trunc('month', d)::date;
  select coalesce(sum((e.value)::numeric * coalesce(t.weight_kg,0) * coalesce(i.price,0)), 0) into m_new
    from wh_daily dl, jsonb_each_text(dl.items) e
    join wh_items i on i.name = e.key
    left join wh_barrel_types t on t.id = i.barrel_type_id
   where dl.day >= date_trunc('month', d)::date;

  select coalesce(sum((e.value)::numeric * coalesce(i.price,0)), 0) into w_old
    from wh_daily dl, jsonb_each_text(dl.items) e join wh_items i on i.name = e.key
   where dl.day >= wstart;
  select coalesce(sum((e.value)::numeric * coalesce(t.weight_kg,0) * coalesce(i.price,0)), 0) into w_new
    from wh_daily dl, jsonb_each_text(dl.items) e
    join wh_items i on i.name = e.key
    left join wh_barrel_types t on t.id = i.barrel_type_id
   where dl.day >= wstart;

  m_rev := coalesce((base->'month'->>'revenue')::numeric, 0);
  m_cost := coalesce((base->'month'->>'cost')::numeric, 0) - m_old + m_new;
  base := base || jsonb_build_object('month',
    (base->'month') || jsonb_build_object('cost', round(m_cost,2), 'net', round(m_rev - m_cost, 2),
      'materials', round(m_new, 2)));

  w_rev := coalesce((base->'week'->>'revenue')::numeric, 0);
  w_op := coalesce((base->'week'->>'operating')::numeric, 0);
  w_lab := coalesce((base->'week'->>'labor')::numeric, 0);
  w_mat := w_new;
  base := base || jsonb_build_object('week',
    (base->'week') || jsonb_build_object('materials', round(w_mat,2),
      'net', round(w_rev - (w_mat + w_op + w_lab), 2)));

  return base;
end $$;

-- ---------- الصلاحيات ----------
do $$
declare f record;
begin
  for f in
    select p.oid::regprocedure as sig from pg_proc p join pg_namespace n on n.oid = p.pronamespace
     where n.nspname = 'public' and p.proname in (
       'wh_types_list','wh_type_add','wh_type_update','wh_type_delete','wh_item_type_set',
       'wh_item_add2','wh_items_v2','wh_stock_view2','wh_settings2','wh_report2','wh_stock_opening_set')
  loop
    execute format('revoke all on function %s from public, anon, authenticated', f.sig);
    execute format('grant execute on function %s to anon', f.sig);
  end loop;
end $$;

notify pgrst, 'reload schema';
