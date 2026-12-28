-- BUSTER: безопасная основа серверного кошелька Supabase.
-- Выполнять только в SQL Editor собственного Supabase-проекта.

create table if not exists public.buster_wallets (
  user_id uuid primary key references auth.users(id) on delete cascade,
  balance numeric(14,2) not null default 0 check (balance >= 0),
  updated_at timestamptz not null default now()
);

create table if not exists public.buster_wallet_transactions (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  amount numeric(14,2) not null,
  transaction_type text not null,
  description text,
  created_at timestamptz not null default now()
);

alter table public.buster_wallets enable row level security;
alter table public.buster_wallet_transactions enable row level security;

-- Пользователь может читать только собственный кошелёк.
drop policy if exists "Read own BUSTER wallet" on public.buster_wallets;
create policy "Read own BUSTER wallet"
  on public.buster_wallets for select
  to authenticated
  using (auth.uid() = user_id);

-- Пользователь может читать только собственную историю.
drop policy if exists "Read own BUSTER transactions" on public.buster_wallet_transactions;
create policy "Read own BUSTER transactions"
  on public.buster_wallet_transactions for select
  to authenticated
  using (auth.uid() = user_id);

-- Никаких клиентских INSERT/UPDATE/DELETE политик здесь намеренно нет.
-- Изменение баланса должно выполняться только доверенной серверной функцией.

create or replace function public.buster_get_my_wallet_balance()
returns numeric
language plpgsql
security definer
set search_path = ''
as $$
declare
  current_balance numeric(14,2);
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;

  insert into public.buster_wallets(user_id, balance)
  values (auth.uid(), 0)
  on conflict (user_id) do nothing;

  select w.balance into current_balance
  from public.buster_wallets as w
  where w.user_id = auth.uid();

  return coalesce(current_balance, 0);
end;
$$;

revoke all on function public.buster_get_my_wallet_balance() from public;
grant execute on function public.buster_get_my_wallet_balance() to authenticated;
