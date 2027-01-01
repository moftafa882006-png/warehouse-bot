-- mig16: تشغيلة إنتاج بالجردل
create table if not exists wh_runs (
  id serial primary key,
  day date not null default current_date,
  bucket_type_id int references wh_bucket_types(id) on delete set null,
  type_name text not null,
  weight_kg numeric(10,2) not null,
  buckets numeric(10,2) not null check (buckets > 0),
  total_kg numeric(14,2) not null,
  materials_cost numeric(14,2) not null default 0,
  extra_cost numeric(14,2) not null default 0,
  total_cost numeric(14,2) not null default 0,
  wholesale_per_bucket numeric(12,2) not null default 0,
  sell_per_bucket numeric(12,2) not null default 0,
  items jsonb not null default '{}'::jsonb,
  created_by uuid references wh_users(id),
  created_at timestamptz not null default now()
);
alter table wh_runs enable row level security;
revoke all on wh_runs from anon, authenticated;
revoke all on sequence wh_runs_id_seq from anon, authenticated;
create index if not exists wh_runs_created on wh_runs (created_at desc);

create or replace function wh_run_create(p_token text, p_type_id int, p_buckets numeric,
  p_extra numeric, p_wholesale numeric, p_sell numeric, p_items jsonb)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare
  u wh_users; b wh_bucket_types; k text; kg numeric; it wh_stock; iw numeric; pr numeric;
  mat numeric := 0; total_kg numeric; cost numeric; bars numeric; nm text;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner','accountant']);

  select * into b from wh_bucket_types where id = p_type_id;
  if b.id is null then return jsonb_build_object('error','bad_type'); end if;
  if p_buckets is null or p_buckets <= 0 or p_buckets > 100000 then return jsonb_build_object('error','bad_buckets'); end if;
  if p_extra is null then p_extra := 0; end if;
  if p_extra < 0 or p_extra > 10000000 then return jsonb_build_object('error','bad_extra'); end if;
  if p_wholesale is null or p_wholesale < 0 then p_wholesale := 0; end if;
  if p_sell is null or p_sell < 0 then p_sell := 0; end if;
  if p_items is null or jsonb_typeof(p_items) <> 'object' then return jsonb_build_object('error','bad_items'); end if;

  total_kg := round(p_buckets * b.weight_kg, 2);

  -- تحقق من الخامات
  for k, kg in select key, value::text::numeric from jsonb_each_text(p_items) loop
    if kg is null or kg <= 0 or kg > 1000000 then return jsonb_build_object('error','bad_qty','item',k); end if;
    select * into it from wh_stock where item = k;
    if it.item is null then return jsonb_build_object('error','unknown_item','item',k); end if;
    select coalesce(t.weight_kg,0) into iw from wh_items i
      left join wh_barrel_types t on t.id = i.barrel_type_id where i.name = k;
    if coalesce(iw,0) <= 0 then return jsonb_build_object('error','no_weight','item',k); end if;
    if kg > round(it.remaining * iw, 2) + 0.001 then
      return jsonb_build_object('error','not_enough','item',k,'available',round(it.remaining * iw,2));
    end if;
  end loop;

  -- خصم الخامات وحساب التكلفة
  for k, kg in select key, value::text::numeric from jsonb_each_text(p_items) loop
    select coalesce(t.weight_kg,0) into iw from wh_items i
      left join wh_barrel_types t on t.id = i.barrel_type_id where i.name = k;
    select coalesce(price,0) into pr from wh_items where name = k;
    mat := mat + round(kg * coalesce(pr,0), 2);
    bars := round(kg / iw, 4);
    update wh_stock set used = used + bars,
                        remaining = greatest(opening - (used + bars), 0)
     where item = k;
  end loop;

  cost := round(mat + p_extra, 2);
  insert into wh_runs(day, bucket_type_id, type_name, weight_kg, buckets, total_kg,
                      materials_cost, extra_cost, total_cost, wholesale_per_bucket, sell_per_bucket, items, created_by)
  values (current_date, b.id, b.name, b.weight_kg, p_buckets, total_kg,
          mat, p_extra, cost, round(p_wholesale,2), round(p_sell,2), p_items, u.id)
  returning id into p_type_id;

  return jsonb_build_object('ok', true, 'id', p_type_id, 'total_kg', total_kg,
    'materials_cost', mat, 'extra_cost', p_extra, 'total_cost', cost,
    'cost_per_bucket', round(cost / p_buckets, 2),
    'revenue', round(p_sell * p_buckets, 2),
    'profit', round(p_sell * p_buckets - cost, 2));
end $$;

create or replace function wh_runs_list(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner','accountant','supervisor']);
  return jsonb_build_object('runs', (
    select coalesce(jsonb_agg(x order by x.created_at desc), '[]'::jsonb) from (
      select r.id, r.day, r.type_name, r.weight_kg, r.buckets, r.total_kg,
             r.materials_cost, r.extra_cost, r.total_cost,
             round(r.total_cost / nullif(r.buckets,0), 2) as cost_per_bucket,
             r.wholesale_per_bucket, r.sell_per_bucket,
             round(r.sell_per_bucket * r.buckets, 2) as revenue,
             round(r.sell_per_bucket * r.buckets - r.total_cost, 2) as profit,
             r.items, r.created_at
        from wh_runs r order by r.created_at desc limit 30
    ) x));
end $$;

do $$
declare f record;
begin
  for f in
    select p.oid::regprocedure as sig from pg_proc p join pg_namespace n on n.oid = p.pronamespace
     where n.nspname = 'public' and p.proname in ('wh_run_create','wh_runs_list')
  loop
    execute format('revoke all on function %s from public, anon, authenticated', f.sig);
    execute format('grant execute on function %s to anon', f.sig);
  end loop;
end $$;

notify pgrst, 'reload schema';
