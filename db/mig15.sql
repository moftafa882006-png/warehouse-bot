-- mig15: نوع الجردل — اسم + وزن الكيلو + سعر الكيلو + التشكيلة للكيلو
create table if not exists wh_bucket_types (
  id serial primary key,
  name text not null unique,
  weight_kg numeric(10,2) not null check (weight_kg > 0 and weight_kg <= 100000),
  price_per_kg numeric(12,2) not null default 0 check (price_per_kg >= 0),
  mix_note text,
  created_at timestamptz not null default now(),
  constraint wh_bucket_name_chk check (char_length(name) between 1 and 40)
);
alter table wh_bucket_types enable row level security;
revoke all on wh_bucket_types from anon, authenticated;
revoke all on sequence wh_bucket_types_id_seq from anon, authenticated;

create or replace function wh_bucket_list(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner','accountant','supervisor']);
  return jsonb_build_object('types', (
    select coalesce(jsonb_agg(jsonb_build_object(
      'id', b.id, 'name', b.name, 'weight_kg', b.weight_kg,
      'price_per_kg', b.price_per_kg, 'mix_note', b.mix_note) order by b.id), '[]'::jsonb)
    from wh_bucket_types b));
end $$;

create or replace function wh_bucket_add(p_token text, p_name text, p_weight numeric, p_price numeric, p_mix text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; nm text; mx text;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  nm := trim(coalesce(p_name, ''));
  mx := nullif(trim(coalesce(p_mix, '')), '');
  if char_length(nm) < 1 or char_length(nm) > 40 then return jsonb_build_object('error','bad_name'); end if;
  if p_weight is null or p_weight <= 0 or p_weight > 100000 then return jsonb_build_object('error','bad_weight'); end if;
  if p_price is null or p_price < 0 or p_price > 10000000 then return jsonb_build_object('error','bad_price'); end if;
  if mx is not null and char_length(mx) > 200 then return jsonb_build_object('error','bad_mix'); end if;
  if exists (select 1 from wh_bucket_types where name = nm) then return jsonb_build_object('error','exists'); end if;
  insert into wh_bucket_types(name, weight_kg, price_per_kg, mix_note)
  values (nm, round(p_weight,2), round(p_price,2), mx);
  return jsonb_build_object('ok', true, 'name', nm);
end $$;

create or replace function wh_bucket_update(p_token text, p_id int, p_name text, p_weight numeric, p_price numeric, p_mix text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; nm text; mx text;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  nm := trim(coalesce(p_name, ''));
  mx := nullif(trim(coalesce(p_mix, '')), '');
  if char_length(nm) < 1 or char_length(nm) > 40 then return jsonb_build_object('error','bad_name'); end if;
  if p_weight is null or p_weight <= 0 or p_weight > 100000 then return jsonb_build_object('error','bad_weight'); end if;
  if p_price is null or p_price < 0 or p_price > 10000000 then return jsonb_build_object('error','bad_price'); end if;
  if mx is not null and char_length(mx) > 200 then return jsonb_build_object('error','bad_mix'); end if;
  if exists (select 1 from wh_bucket_types where name = nm and id <> p_id) then return jsonb_build_object('error','exists'); end if;
  update wh_bucket_types set name = nm, weight_kg = round(p_weight,2),
         price_per_kg = round(p_price,2), mix_note = mx
   where id = p_id;
  if not found then return jsonb_build_object('error','not_found'); end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function wh_bucket_delete(p_token text, p_id int)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  delete from wh_bucket_types where id = p_id;
  if not found then return jsonb_build_object('error','not_found'); end if;
  return jsonb_build_object('ok', true);
end $$;

do $$
declare f record;
begin
  for f in
    select p.oid::regprocedure as sig from pg_proc p join pg_namespace n on n.oid = p.pronamespace
     where n.nspname = 'public' and p.proname in (
       'wh_bucket_list','wh_bucket_add','wh_bucket_update','wh_bucket_delete')
  loop
    execute format('revoke all on function %s from public, anon, authenticated', f.sig);
    execute format('grant execute on function %s to anon', f.sig);
  end loop;
end $$;

notify pgrst, 'reload schema';
