-- StoreFlow Pro database. Run once in Supabase SQL Editor.
create extension if not exists pgcrypto;
create table if not exists public.sf_profiles (
 id uuid primary key references auth.users(id) on delete cascade,
 email text, full_name text, role text not null default 'cashier' check(role in ('admin','cashier')),
 created_at timestamptz not null default now()
);
create or replace function public.sf_new_profile() returns trigger language plpgsql security definer set search_path=public as $$
begin insert into public.sf_profiles(id,email,full_name,role) values(new.id,new.email,coalesce(new.raw_user_meta_data->>'full_name',''), 'cashier') on conflict(id) do nothing; return new; end; $$;
drop trigger if exists sf_auth_user_created on auth.users;
create trigger sf_auth_user_created after insert on auth.users for each row execute procedure public.sf_new_profile();
-- Backfill profiles for auth accounts that were created before this schema was installed.
insert into public.sf_profiles(id,email,full_name,role) select id,email,coalesce(raw_user_meta_data->>'full_name',''),'cashier' from auth.users on conflict(id) do nothing;
create table if not exists public.sf_products(id uuid primary key default gen_random_uuid(),name text not null,category text,sku text,created_at timestamptz not null default now());
create table if not exists public.sf_variants(id uuid primary key default gen_random_uuid(),product_id uuid not null references public.sf_products(id) on delete cascade,color text,size text,barcode text not null unique,sku text,stock integer not null default 0 check(stock>=0),cost numeric(12,2) not null default 0 check(cost>=0),price numeric(12,2) not null default 0 check(price>=0),created_at timestamptz not null default now());
create table if not exists public.sf_sales(id uuid primary key default gen_random_uuid(),invoice_no text unique not null default ('SF-'||to_char(now(),'YYMMDD')||'-'||upper(substr(replace(gen_random_uuid()::text,'-',''),1,6))),customer_name text,subtotal numeric(12,2) not null,discount numeric(12,2) not null default 0,total numeric(12,2) not null,cashier_id uuid references public.sf_profiles(id),cashier_name text,created_at timestamptz not null default now());
create table if not exists public.sf_sale_items(id uuid primary key default gen_random_uuid(),sale_id uuid not null references public.sf_sales(id) on delete cascade,variant_id uuid not null references public.sf_variants(id),quantity integer not null check(quantity>0),price numeric(12,2) not null,cost numeric(12,2) not null default 0);
create table if not exists public.sf_expenses(id uuid primary key default gen_random_uuid(),description text not null,category text,amount numeric(12,2) not null check(amount>0),created_by uuid references public.sf_profiles(id),created_at timestamptz not null default now());
create table if not exists public.sf_settings(id integer primary key default 1 check(id=1),store_name text,store_phone text,store_address text,owner_whatsapp text);
insert into public.sf_settings(id,store_name) values(1,'STORE FLOW') on conflict(id) do nothing;
create or replace function public.sf_create_sale(p_customer_name text,p_subtotal numeric,p_discount numeric,p_items jsonb) returns uuid language plpgsql security definer set search_path=public as $$
declare v_sale uuid; v_item jsonb; v_variant public.sf_variants%rowtype; v_qty integer; v_price numeric;
begin
 if auth.uid() is null then raise exception 'يجب تسجيل الدخول'; end if;
 if jsonb_typeof(p_items) <> 'array' or jsonb_array_length(p_items)=0 then raise exception 'الفاتورة فارغة'; end if;
 insert into public.sf_sales(customer_name,subtotal,discount,total,cashier_id,cashier_name)
 values(nullif(p_customer_name,''),p_subtotal,p_discount,p_subtotal-p_discount,auth.uid(),coalesce((select full_name from public.sf_profiles where id=auth.uid()),'موظف')) returning id into v_sale;
 for v_item in select * from jsonb_array_elements(p_items) loop
  v_qty := (v_item->>'quantity')::integer; v_price := (v_item->>'price')::numeric;
  select * into v_variant from public.sf_variants where id=(v_item->>'variant_id')::uuid for update;
  if not found then raise exception 'الصنف غير موجود'; end if;
  if v_qty<=0 or v_variant.stock<v_qty then raise exception 'الكمية غير كافية للصنف: %',v_variant.barcode; end if;
  update public.sf_variants set stock=stock-v_qty where id=v_variant.id;
  insert into public.sf_sale_items(sale_id,variant_id,quantity,price,cost) values(v_sale,v_variant.id,v_qty,v_price,v_variant.cost);
 end loop;
 return v_sale;
end; $$;
-- RLS: signed-in staff can operate the single shop. Profile role changes restricted to admins.
alter table public.sf_profiles enable row level security;
alter table public.sf_products enable row level security; alter table public.sf_variants enable row level security;
alter table public.sf_sales enable row level security; alter table public.sf_sale_items enable row level security;
alter table public.sf_expenses enable row level security; alter table public.sf_settings enable row level security;
create or replace function public.sf_is_admin() returns boolean language sql stable security definer set search_path=public as $$ select exists(select 1 from public.sf_profiles where id=auth.uid() and role='admin') $$;
drop policy if exists sf_profile_read on public.sf_profiles; create policy sf_profile_read on public.sf_profiles for select to authenticated using (true);
drop policy if exists sf_profile_update on public.sf_profiles; create policy sf_profile_update on public.sf_profiles for update to authenticated using(public.sf_is_admin()) with check(public.sf_is_admin());
-- Products and variants: staff may read; only admins may change catalog/stock manually.
drop policy if exists sf_products_read on public.sf_products; create policy sf_products_read on public.sf_products for select to authenticated using(true);
drop policy if exists sf_products_admin on public.sf_products; create policy sf_products_admin on public.sf_products for all to authenticated using(public.sf_is_admin()) with check(public.sf_is_admin());
drop policy if exists sf_variants_read on public.sf_variants; create policy sf_variants_read on public.sf_variants for select to authenticated using(true);
drop policy if exists sf_variants_admin on public.sf_variants; create policy sf_variants_admin on public.sf_variants for all to authenticated using(public.sf_is_admin()) with check(public.sf_is_admin());
-- Sales are created only through the stock-safe RPC; staff can read their own sales, admins can read all.
drop policy if exists sf_sales_read on public.sf_sales; create policy sf_sales_read on public.sf_sales for select to authenticated using(public.sf_is_admin() or cashier_id=auth.uid());
drop policy if exists sf_sale_items_read on public.sf_sale_items; create policy sf_sale_items_read on public.sf_sale_items for select to authenticated using(public.sf_is_admin() or exists(select 1 from public.sf_sales s where s.id=sale_id and s.cashier_id=auth.uid()));
-- Expenses and shop settings are admin-managed. Signed-in users can read the shop receipt settings.
drop policy if exists sf_expenses_admin on public.sf_expenses; create policy sf_expenses_admin on public.sf_expenses for all to authenticated using(public.sf_is_admin()) with check(public.sf_is_admin());
drop policy if exists sf_settings_read on public.sf_settings; create policy sf_settings_read on public.sf_settings for select to authenticated using(true);
drop policy if exists sf_settings_admin on public.sf_settings; create policy sf_settings_admin on public.sf_settings for all to authenticated using(public.sf_is_admin()) with check(public.sf_is_admin());
grant usage on schema public to authenticated;
grant select,insert,update,delete on public.sf_profiles,public.sf_products,public.sf_variants,public.sf_sales,public.sf_sale_items,public.sf_expenses,public.sf_settings to authenticated;
grant execute on function public.sf_create_sale(text,numeric,numeric,jsonb) to authenticated;

-- StoreFlow update: stock employee role and stock receiving audit log.
alter table public.sf_profiles drop constraint if exists sf_profiles_role_check;
alter table public.sf_profiles add constraint sf_profiles_role_check check (role in ('admin','cashier','stock'));
create or replace function public.sf_can_manage_stock() returns boolean language sql stable security definer set search_path=public as $$
 select exists(select 1 from public.sf_profiles where id=auth.uid() and role in ('admin','stock')) $$;
drop policy if exists sf_products_admin on public.sf_products;
create policy sf_products_admin on public.sf_products for all to authenticated using(public.sf_can_manage_stock()) with check(public.sf_can_manage_stock());
drop policy if exists sf_variants_admin on public.sf_variants;
create policy sf_variants_admin on public.sf_variants for all to authenticated using(public.sf_can_manage_stock()) with check(public.sf_can_manage_stock());
create table if not exists public.sf_stock_movements(
 id uuid primary key default gen_random_uuid(),
 product_id uuid references public.sf_products(id) on delete set null,
 variant_id uuid references public.sf_variants(id) on delete set null,
 movement_type text not null check(movement_type in ('receive','adjust')),
 quantity integer not null,
 note text,
 created_by uuid references public.sf_profiles(id),
 created_at timestamptz not null default now()
);
alter table public.sf_stock_movements enable row level security;
drop policy if exists sf_stock_movements_read on public.sf_stock_movements;
create policy sf_stock_movements_read on public.sf_stock_movements for select to authenticated using(public.sf_is_admin() or public.sf_can_manage_stock());
drop policy if exists sf_stock_movements_insert on public.sf_stock_movements;
create policy sf_stock_movements_insert on public.sf_stock_movements for insert to authenticated with check(public.sf_can_manage_stock() and created_by=auth.uid());
grant select,insert on public.sf_stock_movements to authenticated;
