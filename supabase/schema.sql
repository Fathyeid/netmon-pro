-- NetMon Pro: database schema (PostgreSQL / Supabase)
-- Everything lives in schema "netmon". Re-runnable.
create schema if not exists netmon;
create extension if not exists pgcrypto with schema extensions;
grant usage on schema netmon to anon, authenticated, service_role;

-- ---------- profiles & roles ----------
create table if not exists netmon.profiles (
  user_id uuid primary key,
  email text not null,
  full_name text,
  role text not null default 'pending' check (role in ('pending','viewer','it_support','network_admin','super_admin')),
  created_at timestamptz not null default now()
);

create table if not exists netmon.settings (
  key text primary key,
  value jsonb not null,
  updated_at timestamptz not null default now()
);

create table if not exists netmon.probes (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  key_hash text not null unique,
  site text,
  created_by uuid,
  created_at timestamptz not null default now(),
  last_seen timestamptz,
  version text,
  host text,
  info jsonb not null default '{}'::jsonb
);

create table if not exists netmon.devices (
  id uuid primary key,
  probe_id uuid references netmon.probes(id) on delete set null,
  origin text not null default 'discovered' check (origin in ('discovered','manual','import')),
  ip text not null,
  mac text,
  hostname text,
  vendor text,
  model text,
  dtype text not null default 'unknown',
  dtype_auto text,
  custom_name text,
  description text,
  notes text,
  group_name text,
  location text,
  critical boolean not null default false,
  monitored boolean not null default true,
  parent_id uuid references netmon.devices(id) on delete set null,
  check_method text not null default 'auto',
  check_port int,
  status text not null default 'unknown' check (status in ('online','offline','unstable','unreachable','unknown')),
  is_new boolean not null default true,
  rtt_ms real,
  loss_pct real,
  open_ports int[],
  first_seen timestamptz not null default now(),
  last_seen timestamptz,
  last_checked timestamptz,
  last_change timestamptz,
  snmp jsonb,
  ap jsonb,
  created_at timestamptz not null default now()
);
create index if not exists devices_ip_idx on netmon.devices(ip);
create index if not exists devices_mac_idx on netmon.devices(mac);

create table if not exists netmon.ip_history (
  id bigserial primary key,
  device_id uuid not null references netmon.devices(id) on delete cascade,
  ip text not null,
  first_seen timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  unique (device_id, ip)
);

create table if not exists netmon.outages (
  id uuid primary key,
  device_id uuid not null references netmon.devices(id) on delete cascade,
  kind text not null default 'confirmed' check (kind in ('confirmed','unreachable')),
  via_device_id uuid,
  started_at timestamptz not null,
  ended_at timestamptz,
  ip text,
  mac text,
  note text
);
create index if not exists outages_dev_idx on netmon.outages(device_id, started_at desc);
create index if not exists outages_open_idx on netmon.outages(device_id) where ended_at is null;

create table if not exists netmon.samples (
  device_id uuid not null references netmon.devices(id) on delete cascade,
  ts timestamptz not null,
  checks int not null,
  ok int not null,
  loss_pct real not null,
  rtt_avg real,
  rtt_max real,
  primary key (device_id, ts)
);

create table if not exists netmon.daily (
  device_id uuid not null references netmon.devices(id) on delete cascade,
  day date not null,
  checks bigint not null default 0,
  ok bigint not null default 0,
  clean bigint not null default 0,
  loss_sum double precision not null default 0,
  loss_n bigint not null default 0,
  rtt_sum double precision not null default 0,
  rtt_n bigint not null default 0,
  rtt_max real,
  primary key (device_id, day)
);

create table if not exists netmon.alerts (
  id uuid primary key default gen_random_uuid(),
  ts timestamptz not null default now(),
  severity text not null default 'warning' check (severity in ('info','warning','critical')),
  kind text not null,
  device_id uuid references netmon.devices(id) on delete cascade,
  title text not null,
  message text,
  ack_by text,
  ack_at timestamptz,
  notified jsonb not null default '{}'::jsonb
);
create index if not exists alerts_ts_idx on netmon.alerts(ts desc);

create table if not exists netmon.commands (
  id uuid primary key default gen_random_uuid(),
  device_id uuid references netmon.devices(id) on delete cascade,
  kind text not null check (kind in ('ping','traceroute','dns','port','tcp','arp','loss','snmp','scan')),
  params jsonb not null default '{}'::jsonb,
  status text not null default 'pending' check (status in ('pending','running','done','error')),
  result jsonb,
  created_by text,
  created_at timestamptz not null default now(),
  finished_at timestamptz
);

create table if not exists netmon.audit_log (
  id bigserial primary key,
  ts timestamptz not null default now(),
  user_id uuid,
  email text,
  action text not null,
  target text,
  detail jsonb
);

create table if not exists netmon.report_schedules (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  report text not null,
  frequency text not null check (frequency in ('daily','weekly','monthly')),
  recipients text not null,
  enabled boolean not null default true,
  last_sent timestamptz,
  created_by text
);

-- ---------- helpers ----------
create or replace function netmon.my_role() returns text
language sql stable security definer set search_path = netmon, public as $$
  select coalesce((select role from netmon.profiles where user_id = auth.uid()), 'none')
$$;
create or replace function netmon.can_read() returns boolean language sql stable security definer set search_path = netmon, public as $$
  select netmon.my_role() in ('viewer','it_support','network_admin','super_admin') $$;
create or replace function netmon.can_support() returns boolean language sql stable security definer set search_path = netmon, public as $$
  select netmon.my_role() in ('it_support','network_admin','super_admin') $$;
create or replace function netmon.can_admin() returns boolean language sql stable security definer set search_path = netmon, public as $$
  select netmon.my_role() in ('network_admin','super_admin') $$;
create or replace function netmon.is_super() returns boolean language sql stable security definer set search_path = netmon, public as $$
  select netmon.my_role() = 'super_admin' $$;

create or replace function netmon.claim_profile() returns text
language plpgsql security definer set search_path = netmon, public as $$
declare r text; owners jsonb; em text := lower(coalesce(auth.email(), ''));
begin
  if auth.uid() is null then return 'none'; end if;
  select value into owners from netmon.settings where key = 'owner_emails';
  insert into netmon.profiles(user_id, email, role)
  values (auth.uid(), em, case when owners ? em then 'super_admin' else 'pending' end)
  on conflict (user_id) do nothing;
  select role into r from netmon.profiles where user_id = auth.uid();
  if r = 'pending' and owners ? em then
    update netmon.profiles set role = 'super_admin' where user_id = auth.uid(); r := 'super_admin';
  end if;
  return r;
end $$;

create or replace function netmon.write_audit(p_action text, p_target text, p_detail jsonb default null) returns void
language plpgsql security definer set search_path = netmon, public as $$
begin
  if netmon.my_role() in ('none','pending') then return; end if;
  insert into netmon.audit_log(user_id, email, action, target, detail)
  values (auth.uid(), auth.email(), p_action, p_target, p_detail);
end $$;

create or replace function netmon.register_probe(p_name text, p_site text default null) returns jsonb
language plpgsql security definer set search_path = netmon, public, extensions as $$
declare k text; pid uuid;
begin
  if not netmon.is_super() then raise exception 'forbidden'; end if;
  k := 'nmk_' || encode(gen_random_bytes(24), 'hex');
  insert into netmon.probes(name, site, key_hash, created_by) values (p_name, p_site, encode(digest(k, 'sha256'), 'hex'), auth.uid()) returning id into pid;
  perform netmon.write_audit('probe.register', p_name, jsonb_build_object('probe_id', pid));
  return jsonb_build_object('probe_id', pid, 'key', k);
end $$;

create or replace function netmon.probe_auth(p_key text) returns uuid
language plpgsql security definer set search_path = netmon, public, extensions as $$
declare pid uuid;
begin
  select id into pid from netmon.probes where key_hash = encode(digest(coalesce(p_key,''), 'sha256'), 'hex');
  if pid is null then raise exception 'invalid probe key' using errcode = '28000'; end if;
  return pid;
end $$;

create or replace function netmon.probe_sync(p_key text, p jsonb) returns jsonb
language plpgsql security definer set search_path = netmon, public, extensions as $$
declare
  pid uuid := netmon.probe_auth(p_key);
  d jsonb; o jsonb; s jsonb; a jsonb; c jsonb;
  cfg jsonb; cmds jsonb; scheds jsonb;
begin
  update netmon.probes set last_seen = now(), version = p->>'version', host = p->>'host', info = coalesce(p->'info', info) where id = pid;

  for d in select * from jsonb_array_elements(coalesce(p->'devices', '[]'::jsonb)) loop
    insert into netmon.devices as t (id, probe_id, ip, mac, hostname, vendor, model, dtype, dtype_auto, status, is_new, rtt_ms, loss_pct, open_ports,
                                     first_seen, last_seen, last_checked, last_change, snmp, ap, parent_id)
    values ((d->>'id')::uuid, pid, d->>'ip', nullif(d->>'mac',''), nullif(d->>'hostname',''), nullif(d->>'vendor',''), nullif(d->>'model',''),
            coalesce(d->>'dtype','unknown'), d->>'dtype', coalesce(d->>'status','unknown'), true,
            (d->>'rtt_ms')::real, (d->>'loss_pct')::real,
            case when jsonb_typeof(d->'open_ports') = 'array' then array(select jsonb_array_elements_text(d->'open_ports')::int) else null end,
            coalesce((d->>'first_seen')::timestamptz, now()), (d->>'last_seen')::timestamptz, (d->>'last_checked')::timestamptz,
            (d->>'last_change')::timestamptz, d->'snmp', d->'ap', nullif(d->>'parent_id','')::uuid)
    on conflict (id) do update set
      probe_id = pid,
      ip = excluded.ip,
      mac = coalesce(excluded.mac, t.mac),
      hostname = coalesce(excluded.hostname, t.hostname),
      vendor = coalesce(excluded.vendor, t.vendor),
      model = coalesce(excluded.model, t.model),
      dtype_auto = excluded.dtype_auto,
      dtype = case when t.dtype = 'unknown' then excluded.dtype else t.dtype end,
      status = excluded.status,
      rtt_ms = excluded.rtt_ms,
      loss_pct = excluded.loss_pct,
      open_ports = coalesce(excluded.open_ports, t.open_ports),
      last_seen = coalesce(excluded.last_seen, t.last_seen),
      last_checked = excluded.last_checked,
      last_change = coalesce(excluded.last_change, t.last_change),
      snmp = coalesce(excluded.snmp, t.snmp),
      ap = coalesce(excluded.ap, t.ap),
      parent_id = coalesce(t.parent_id, excluded.parent_id);
    insert into netmon.ip_history(device_id, ip) values ((d->>'id')::uuid, d->>'ip')
      on conflict (device_id, ip) do update set last_seen = now();
  end loop;

  for o in select * from jsonb_array_elements(coalesce(p->'outages', '[]'::jsonb)) loop
    insert into netmon.outages as t (id, device_id, kind, via_device_id, started_at, ended_at, ip, mac, note)
    values ((o->>'id')::uuid, (o->>'device_id')::uuid, coalesce(o->>'kind','confirmed'), nullif(o->>'via_device_id','')::uuid,
            (o->>'started_at')::timestamptz, (o->>'ended_at')::timestamptz, o->>'ip', o->>'mac', o->>'note')
    on conflict (id) do update set ended_at = excluded.ended_at, kind = excluded.kind, via_device_id = excluded.via_device_id;
  end loop;

  for s in select * from jsonb_array_elements(coalesce(p->'samples', '[]'::jsonb)) loop
    insert into netmon.samples(device_id, ts, checks, ok, loss_pct, rtt_avg, rtt_max)
    values ((s->>'device_id')::uuid, (s->>'ts')::timestamptz, (s->>'checks')::int, (s->>'ok')::int, (s->>'loss_pct')::real,
            (s->>'rtt_avg')::real, (s->>'rtt_max')::real)
    on conflict (device_id, ts) do nothing;
    if found then
      insert into netmon.daily as t (device_id, day, checks, ok, clean, loss_sum, loss_n, rtt_sum, rtt_n, rtt_max)
      values ((s->>'device_id')::uuid, ((s->>'ts')::timestamptz at time zone 'UTC')::date, (s->>'checks')::int, (s->>'ok')::int,
              case when (s->>'loss_pct')::real = 0 then (s->>'checks')::int else 0 end,
              (s->>'loss_pct')::double precision * (s->>'checks')::int, (s->>'checks')::int,
              coalesce((s->>'rtt_avg')::double precision * nullif((s->>'ok')::int, 0), 0), (s->>'ok')::int, (s->>'rtt_max')::real)
      on conflict (device_id, day) do update set
        checks = t.checks + excluded.checks, ok = t.ok + excluded.ok, clean = t.clean + excluded.clean,
        loss_sum = t.loss_sum + excluded.loss_sum, loss_n = t.loss_n + excluded.loss_n,
        rtt_sum = t.rtt_sum + excluded.rtt_sum, rtt_n = t.rtt_n + excluded.rtt_n,
        rtt_max = greatest(t.rtt_max, excluded.rtt_max);
    end if;
  end loop;

  for a in select * from jsonb_array_elements(coalesce(p->'alerts', '[]'::jsonb)) loop
    insert into netmon.alerts(id, ts, severity, kind, device_id, title, message, notified)
    values ((a->>'id')::uuid, coalesce((a->>'ts')::timestamptz, now()), coalesce(a->>'severity','warning'), a->>'kind',
            nullif(a->>'device_id','')::uuid, a->>'title', a->>'message', coalesce(a->'notified','{}'::jsonb))
    on conflict (id) do nothing;
  end loop;

  for c in select * from jsonb_array_elements(coalesce(p->'results', '[]'::jsonb)) loop
    update netmon.commands set status = coalesce(c->>'status','done'), result = c->'result', finished_at = now() where id = (c->>'id')::uuid;
  end loop;

  select coalesce(jsonb_agg(jsonb_build_object('id', id, 'ip', ip, 'mac', mac, 'monitored', monitored, 'critical', critical,
         'parent_id', parent_id, 'check_method', check_method, 'check_port', check_port, 'origin', origin, 'probe_id', probe_id,
         'is_new', is_new)), '[]'::jsonb)
    into cfg from netmon.devices where probe_id = pid or probe_id is null;

  update netmon.commands set status = 'running' where status = 'pending' and created_at > now() - interval '10 minutes';
  select coalesce(jsonb_agg(jsonb_build_object('id', id, 'device_id', device_id, 'kind', kind, 'params', params,
         'ip', (select ip from netmon.devices where id = device_id))), '[]'::jsonb)
    into cmds from netmon.commands where status = 'running' and finished_at is null and created_at > now() - interval '10 minutes';

  select coalesce(jsonb_agg(to_jsonb(r)), '[]'::jsonb) into scheds from netmon.report_schedules r where enabled;

  return jsonb_build_object(
    'server_time', now(),
    'probe_id', pid,
    'settings', (select coalesce(jsonb_object_agg(key, value), '{}'::jsonb) from netmon.settings where key in ('monitoring','alerts')),
    'devices', cfg,
    'commands', cmds,
    'report_schedules', scheds);
end $$;

create or replace function netmon.probe_report_sent(p_key text, p_id uuid) returns void
language plpgsql security definer set search_path = netmon, public, extensions as $$
begin
  perform netmon.probe_auth(p_key);
  update netmon.report_schedules set last_sent = now() where id = p_id;
end $$;

create or replace function netmon.probe_report_data(p_key text, p_from timestamptz, p_to timestamptz) returns jsonb
language plpgsql security definer set search_path = netmon, public, extensions as $$
begin
  perform netmon.probe_auth(p_key);
  return (select coalesce(jsonb_agg(jsonb_build_object(
      'name', coalesce(d.custom_name, d.hostname, d.ip), 'ip', d.ip, 'mac', d.mac, 'type', d.dtype, 'status', d.status,
      'outages', s.outage_count, 'downtime_s', s.downtime_s, 'avail', s.availability_pct, 'stability', s.stability_pct,
      'loss', s.loss_pct, 'rtt_avg', s.rtt_avg, 'rtt_max', s.rtt_max) order by s.outage_count desc), '[]'::jsonb)
    from netmon.devices d join netmon.period_stats(p_from, p_to) s on s.device_id = d.id);
end $$;

create or replace function netmon.probe_maintenance(p_key text, p_keep_days int default 14) returns jsonb
language plpgsql security definer set search_path = netmon, public, extensions as $$
declare n1 bigint; n2 bigint;
begin
  perform netmon.probe_auth(p_key);
  delete from netmon.samples where ts < now() - make_interval(days => greatest(p_keep_days, 3)); get diagnostics n1 = row_count;
  delete from netmon.commands where created_at < now() - interval '30 days'; get diagnostics n2 = row_count;
  return jsonb_build_object('samples_deleted', n1, 'commands_deleted', n2);
end $$;

create or replace function netmon.period_stats(p_from timestamptz, p_to timestamptz)
returns table (device_id uuid, outage_count bigint, downtime_s double precision, avg_downtime_s double precision,
               last_failure timestamptz, last_recovery timestamptz, checks bigint, ok bigint, clean bigint,
               availability_pct double precision, stability_pct double precision, loss_pct double precision,
               rtt_avg double precision, rtt_max real)
language sql stable set search_path = netmon, public as $$
  with o as (
    select x.device_id,
           count(*) filter (where kind = 'confirmed') as n,
           coalesce(sum(extract(epoch from (least(coalesce(ended_at, now()), p_to) - greatest(started_at, p_from)))) filter (where kind = 'confirmed'), 0) as dt,
           max(started_at) filter (where kind = 'confirmed') as lf,
           max(ended_at) filter (where kind = 'confirmed') as lr
    from netmon.outages x
    where started_at < p_to and coalesce(ended_at, now()) > p_from
    group by x.device_id
  ), dl as (
    select x.device_id, sum(checks) checks, sum(ok) ok, sum(clean) clean, sum(loss_sum) loss_sum, sum(loss_n) loss_n,
           sum(rtt_sum) rtt_sum, sum(rtt_n) rtt_n, max(rtt_max) rtt_max
    from netmon.daily x where day >= (p_from at time zone 'UTC')::date and day <= (p_to at time zone 'UTC')::date group by x.device_id
  )
  select d.id, coalesce(o.n, 0), coalesce(o.dt, 0)::double precision, (case when coalesce(o.n, 0) > 0 then o.dt / o.n else 0 end)::double precision,
         o.lf, o.lr, coalesce(dl.checks, 0), coalesce(dl.ok, 0), coalesce(dl.clean, 0),
         (case when coalesce(dl.checks, 0) > 0 then 100.0 * dl.ok / dl.checks end)::double precision,
         (case when coalesce(dl.checks, 0) > 0 then 100.0 * dl.clean / dl.checks end)::double precision,
         (case when coalesce(dl.loss_n, 0) > 0 then dl.loss_sum / dl.loss_n end)::double precision,
         (case when coalesce(dl.rtt_n, 0) > 0 then dl.rtt_sum / dl.rtt_n end)::double precision,
         dl.rtt_max
  from netmon.devices d left join o on o.device_id = d.id left join dl on dl.device_id = d.id
$$;

-- ---------- RLS ----------
alter table netmon.profiles enable row level security;
alter table netmon.settings enable row level security;
alter table netmon.probes enable row level security;
alter table netmon.devices enable row level security;
alter table netmon.ip_history enable row level security;
alter table netmon.outages enable row level security;
alter table netmon.samples enable row level security;
alter table netmon.daily enable row level security;
alter table netmon.alerts enable row level security;
alter table netmon.commands enable row level security;
alter table netmon.audit_log enable row level security;
alter table netmon.report_schedules enable row level security;

do $$ declare t text; begin
  foreach t in array array['devices','ip_history','outages','samples','daily','alerts','commands','settings','report_schedules'] loop
    execute format('drop policy if exists nm_read on netmon.%I', t);
    execute format('create policy nm_read on netmon.%I for select to authenticated using (netmon.can_read())', t);
  end loop;
end $$;

drop policy if exists nm_profiles_read on netmon.profiles;
create policy nm_profiles_read on netmon.profiles for select to authenticated using (user_id = auth.uid() or netmon.is_super());
drop policy if exists nm_profiles_write on netmon.profiles;
create policy nm_profiles_write on netmon.profiles for update to authenticated using (netmon.is_super()) with check (netmon.is_super());
drop policy if exists nm_profiles_del on netmon.profiles;
create policy nm_profiles_del on netmon.profiles for delete to authenticated using (netmon.is_super() and user_id <> auth.uid());
drop policy if exists nm_probes_read on netmon.probes;
create policy nm_probes_read on netmon.probes for select to authenticated using (netmon.can_read());
drop policy if exists nm_probes_del on netmon.probes;
create policy nm_probes_del on netmon.probes for delete to authenticated using (netmon.is_super());
drop policy if exists nm_audit_read on netmon.audit_log;
create policy nm_audit_read on netmon.audit_log for select to authenticated using (netmon.can_admin());

drop policy if exists nm_dev_ins on netmon.devices;
create policy nm_dev_ins on netmon.devices for insert to authenticated with check (netmon.can_admin());
drop policy if exists nm_dev_upd on netmon.devices;
create policy nm_dev_upd on netmon.devices for update to authenticated using (netmon.can_support()) with check (netmon.can_support());
drop policy if exists nm_dev_del on netmon.devices;
create policy nm_dev_del on netmon.devices for delete to authenticated using (netmon.can_admin());

create or replace function netmon.devices_support_guard() returns trigger language plpgsql security definer set search_path = netmon, public as $$
begin
  if auth.uid() is not null and netmon.my_role() = 'it_support' then
    if (new.ip, new.custom_name, new.critical, new.monitored, new.parent_id, new.group_name, new.location, new.dtype, new.check_method, new.check_port, new.is_new)
       is distinct from (old.ip, old.custom_name, old.critical, old.monitored, old.parent_id, old.group_name, old.location, old.dtype, old.check_method, old.check_port, old.is_new) then
      raise exception 'IT support can only edit notes and description';
    end if;
  end if;
  return new;
end $$;
drop trigger if exists devices_support_guard on netmon.devices;
create trigger devices_support_guard before update on netmon.devices for each row execute function netmon.devices_support_guard();

drop policy if exists nm_alert_upd on netmon.alerts;
create policy nm_alert_upd on netmon.alerts for update to authenticated using (netmon.can_support()) with check (netmon.can_support());
drop policy if exists nm_cmd_ins on netmon.commands;
create policy nm_cmd_ins on netmon.commands for insert to authenticated with check (netmon.can_support());
drop policy if exists nm_set_w on netmon.settings;
create policy nm_set_w on netmon.settings for insert to authenticated with check (netmon.can_admin());
drop policy if exists nm_set_u on netmon.settings;
create policy nm_set_u on netmon.settings for update to authenticated using (netmon.can_admin()) with check (netmon.can_admin());
drop policy if exists nm_rs_w on netmon.report_schedules;
create policy nm_rs_w on netmon.report_schedules for all to authenticated using (netmon.can_admin()) with check (netmon.can_admin());

-- ---------- grants ----------
revoke all on all tables in schema netmon from anon;
grant select, insert, update, delete on all tables in schema netmon to authenticated;
grant usage, select on all sequences in schema netmon to authenticated;
revoke execute on all functions in schema netmon from public, anon, authenticated;
grant execute on function netmon.my_role(), netmon.can_read(), netmon.can_support(), netmon.can_admin(), netmon.is_super(),
  netmon.claim_profile(), netmon.write_audit(text, text, jsonb), netmon.register_probe(text, text), netmon.period_stats(timestamptz, timestamptz) to authenticated;
grant execute on function netmon.probe_sync(text, jsonb), netmon.probe_maintenance(text, int),
  netmon.probe_report_sent(text, uuid), netmon.probe_report_data(text, timestamptz, timestamptz) to anon, authenticated;
grant all on all tables in schema netmon to service_role;
grant execute on all functions in schema netmon to service_role;

insert into netmon.settings(key, value) values
  ('owner_emails', '["fathyeid620@gmail.com","sir284067@gmail.com","mos359281@gmail.com"]'::jsonb),
  ('monitoring', '{"interval_s":10,"timeout_ms":1500,"retries":3,"confirm_fails":3,"unstable_loss_pct":10,"rtt_warn_ms":300,"ranges":[],"auto_discover":true,"discovery_interval_min":15}'::jsonb),
  ('alerts', '{"on_down":true,"on_up":true,"on_new":true,"on_ap_down":true,"loss_pct":20,"rtt_ms":500,"flap_count":4,"flap_window_min":60,"group_down":3,"only_critical_external":true,"telegram_chat_id":"","email_to":""}'::jsonb)
on conflict (key) do nothing;
