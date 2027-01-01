-- mig17: تشكيلة الجردل بقت قايمة أصناف وكيلو لكل جردل
create table if not exists wh_bucket_mix (
  bucket_type_id int not null references wh_bucket_types(id) on delete cascade,
  item text not null,
  kg_per_bucket numeric(10,3) not null check (kg_per_bucket > 0),
  primary key (bucket_type_id, item)
);
alter table wh_bucket_mix enable row level security;
revoke all on wh_bucket_mix from anon, authenticated;

create or replace function wh_bucket_list(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner','accountant','supervisor']);
  return jsonb_build_object('types', (
    select coalesce(jsonb_agg(jsonb_build_object(
      'id', b.id, 'name', b.name, 'weight_kg', b.weight_kg,
      'price_per_kg', b.price_per_kg, 'mix_note', b.mix_note,
      'mix', coalesce((select jsonb_agg(jsonb_build_object('item', m.item, 'kg', m.kg_per_bucket) order by m.item)
                         from wh_bucket_mix m where m.bucket_type_id = b.id), '[]'::jsonb)
    ) order by b.id), '[]'::jsonb)
    from wh_bucket_types b));
end $$;

create or replace function wh_bucket_save(p_token text, p_id int, p_name text, p_weight numeric,
  p_price numeric, p_mix_note text, p_items jsonb)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; nm text; mx text; k text; kg numeric; bid int;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner']);
  nm := trim(coalesce(p_name, ''));
  mx := nullif(trim(coalesce(p_mix_note, '')), '');
  if char_length(nm) < 1 or char_length(nm) > 40 then return jsonb_build_object('error','bad_name'); end if;
  if p_weight is null or p_weight <= 0 or p_weight > 100000 then return jsonb_build_object('error','bad_weight'); end if;
  if p_price is null or p_price < 0 or p_price > 10000000 then return jsonb_build_object('error','bad_price'); end if;
  if p_items is not null and jsonb_typeof(p_items) <> 'object' then return jsonb_build_object('error','bad_mix'); end if;
  for k, kg in select key, value::text::numeric from jsonb_each_text(coalesce(p_items, '{}'::jsonb)) loop
    if kg is null or kg <= 0 or kg > 100000 then return jsonb_build_object('error','bad_mix','item',k); end if;
    if not exists (select 1 from wh_items where name = k) then return jsonb_build_object('error','unknown_item','item',k); end if;
  end loop;
  if p_id is null then
    if exists (select 1 from wh_bucket_types where name = nm) then return jsonb_build_object('error','exists'); end if;
    insert into wh_bucket_types(name, weight_kg, price_per_kg, mix_note)
    values (nm, round(p_weight,2), round(p_price,2), mx) returning id into bid;
  else
    if exists (select 1 from wh_bucket_types where name = nm and id <> p_id) then return jsonb_build_object('error','exists'); end if;
    update wh_bucket_types set name = nm, weight_kg = round(p_weight,2),
           price_per_kg = round(p_price,2), mix_note = mx where id = p_id;
    if not found then return jsonb_build_object('error','not_found'); end if;
    bid := p_id;
    delete from wh_bucket_mix where bucket_type_id = bid;
  end if;
  insert into wh_bucket_mix(bucket_type_id, item, kg_per_bucket)
    select bid, key, round(value::text::numeric, 3) from jsonb_each_text(coalesce(p_items, '{}'::jsonb));
  return jsonb_build_object('ok', true, 'id', bid);
end $$;

do $$
declare f record;
begin
  for f in
    select p.oid::regprocedure as sig from pg_proc p join pg_namespace n on n.oid = p.pronamespace
     where n.nspname = 'public' and p.proname in ('wh_bucket_list','wh_bucket_save')
  loop
    execute format('revoke all on function %s from public, anon, authenticated', f.sig);
    execute format('grant execute on function %s to anon', f.sig);
  end loop;
end $$;

notify pgrst, 'reload schema';
