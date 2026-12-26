-- شاشة التسجيل: بيانات أقل حاجة للمشرف (أصناف + المتاح + تسجيل النهاردة)
create or replace function wh_log_screen(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; t wh_daily;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner','supervisor']);
  select * into t from wh_daily where day = current_date;
  return jsonb_build_object(
    'date', current_date,
    'today', case when t.day is null then null else jsonb_build_object(
        'revenue', t.revenue, 'operating', t.operating, 'net', t.revenue - t.operating, 'items', t.items) end,
    'items', (select coalesce(jsonb_agg(jsonb_build_object('name', item, 'remaining', remaining) order by item), '[]'::jsonb)
                from wh_stock));
end $$;

-- نظرة عامة للتقارير بس (صاحب الورشة والمحاسب) — المشرف مالوش دعوة بأرقام الإيراد
create or replace function wh_overview(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions, pg_temp as $$
declare u wh_users; t wh_daily; rows jsonb;
begin
  u := wh_auth(p_token);
  perform wh_require(u, array['owner','accountant']);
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

revoke all on function wh_log_screen(text) from public, anon, authenticated;
grant execute on function wh_log_screen(text) to anon;

notify pgrst, 'reload schema';
