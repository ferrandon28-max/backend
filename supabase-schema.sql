-- ════════════════════════════════════════════
-- QUANTUMSTREAM — Schema de Supabase
-- Ejecuta esto en: supabase.com → tu proyecto
-- → SQL Editor → New Query → pega esto → Run
-- ════════════════════════════════════════════

-- USUARIOS
create table if not exists users (
  id                    bigserial primary key,
  name                  text not null,
  email                 text unique not null,
  password_hash         text not null,
  subscribed            boolean default false,
  subscribed_at         timestamptz,
  stripe_customer_id    text,
  stripe_payment_intent text,
  created_at            timestamptz default now()
);

-- PAGOS
create table if not exists payments (
  id                    bigserial primary key,
  user_id               bigint references users(id),
  amount                integer not null,   -- en centavos (8500 = $85 MXN)
  currency              text default 'mxn',
  stripe_payment_intent text,
  status                text,
  created_at            timestamptz default now()
);

-- CONFIGURACIÓN DEL STREAM (una sola fila)
create table if not exists stream_config (
  id         integer primary key default 1,
  live       boolean default false,
  title      text default 'Sin transmisión',
  viewers    integer default 0,
  updated_at timestamptz default now()
);

-- Fila inicial de stream_config
insert into stream_config (id, live, title, viewers)
values (1, false, 'Partido en vivo', 0)
on conflict (id) do nothing;

-- ── SEGURIDAD (Row Level Security) ──────────
alter table users enable row level security;
alter table payments enable row level security;
alter table stream_config enable row level security;

-- Solo el service_key del backend puede leer/escribir users y payments
-- (el frontend nunca accede directamente a Supabase)
create policy "backend_only_users" on users
  using (false);  -- bloquea acceso directo desde cliente

create policy "backend_only_payments" on payments
  using (false);

-- stream_config es público para lectura
create policy "public_read_stream" on stream_config
  for select using (true);

create policy "backend_write_stream" on stream_config
  for all using (false);  -- solo backend con service_key puede escribir
