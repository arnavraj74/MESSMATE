-- MessMate schema. Run once in Supabase: SQL Editor > New query > Run.
create extension if not exists pgcrypto with schema extensions;

create table messes (id text primary key);

create table counters (
  id int generated always as identity primary key,
  mess_id text not null references messes,
  name text not null unique
);

-- Used to make the rotating QR. No policy, so the app can never read it.
create table counter_secrets (
  counter_id int primary key references counters,
  secret text not null default gen_random_uuid()::text
);

create table students (
  id bigint generated always as identity primary key,
  email text not null unique check (email = lower(email)),
  name text not null,
  roll_no text not null unique,
  photo_url text,
  type text not null check (type in ('hostel','pg')),
  hostel text not null,               -- 'PG' for PG/flat students
  valid_until date not null
);

create table staff (
  email text primary key check (email = lower(email)),
  role text not null check (role in ('admin','manager','staff')),
  mess_id text references messes,
  check (role = 'admin' or mess_id is not null)
);

create table access_rules (
  hostel text not null,
  counter_id int not null references counters,
  primary key (hostel, counter_id)
);

create table meal_timings (
  mess_id text not null references messes,
  day_type text not null check (day_type in ('weekday','weekend')),
  meal text not null check (meal in ('breakfast','lunch','snacks','dinner')),
  starts time not null,
  ends time not null check (ends > starts),
  primary key (mess_id, day_type, meal)
);

create table menu (
  mess_id text not null references messes,
  day int not null check (day between 1 and 7),   -- 1 = Monday
  meal text not null check (meal in ('breakfast','lunch','snacks','dinner')),
  items text not null,
  primary key (mess_id, day, meal)
);

create table attendance (
  student_id bigint not null references students,
  counter_id int not null references counters,
  meal_date date not null,
  meal text not null,
  plate_no int not null,
  scanned_at timestamptz not null default now(),
  primary key (student_id, meal_date, meal)        -- one plate per meal
);

create table plate_counters (
  counter_id int references counters,
  meal_date date,
  meal text,
  last_no int not null,
  primary key (counter_id, meal_date, meal)
);

-- Who is logged in?
create function my_email() returns text language sql stable as
$$ select lower(auth.jwt() ->> 'email') $$;

create function my_role() returns text language sql stable
security definer set search_path = public as
$$ select role from staff where email = my_email() $$;

create function can_manage(p_mess text, p_roles text[]) returns boolean
language sql stable security definer set search_path = public as
$$ select exists (select 1 from staff where email = my_email()
     and (role = 'admin' or (role = any(p_roles) and mess_id = p_mess))) $$;

-- Text for the counter's QR. Changes every 30 seconds.
create function qr_token(p_counter int, p_slot bigint) returns text
language sql stable security definer set search_path = public, extensions as
$$ select encode(hmac(p_slot::text, secret, 'sha256'), 'hex')
   from counter_secrets where counter_id = p_counter $$;

create function get_counter_qr(p_counter int) returns text
language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from counters c where c.id = p_counter
                 and can_manage(c.mess_id, array['manager','staff'])) then
    raise exception 'Not allowed';
  end if;
  return p_counter || ':' || qr_token(p_counter, floor(extract(epoch from now()) / 30)::bigint);
end $$;

create function scan_meal(p_counter int, p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  s students; a attendance;
  v_now timestamp := now() at time zone 'Asia/Kolkata';
  v_slot bigint := floor(extract(epoch from now()) / 30);
  v_meal text; v_plate int;
begin
  select * into s from students where email = my_email();
  if not found then return '{"ok":false,"reason":"Not registered"}'; end if;
  if s.valid_until < v_now::date then return '{"ok":false,"reason":"Plan expired"}'; end if;

  -- current or previous QR, to allow for a slow scan
  if p_token is null or not coalesce(p_token in (qr_token(p_counter, v_slot),
                                                 qr_token(p_counter, v_slot - 1)), false) then
    return '{"ok":false,"reason":"QR expired, scan again"}';
  end if;

  if not exists (select 1 from access_rules where hostel = s.hostel and counter_id = p_counter) then
    return '{"ok":false,"reason":"Not your mess"}';
  end if;

  select t.meal into v_meal from meal_timings t
    join counters c on c.mess_id = t.mess_id and c.id = p_counter
   where t.day_type = case when extract(isodow from v_now) >= 6 then 'weekend' else 'weekday' end
     and v_now::time between t.starts and t.ends
   order by t.starts limit 1;
  if v_meal is null then return '{"ok":false,"reason":"No meal is being served now"}'; end if;

  -- stops two scans by the same student running at once
  perform pg_advisory_xact_lock(s.id);

  select * into a from attendance
   where student_id = s.id and meal_date = v_now::date and meal = v_meal;

  if not found then
    insert into plate_counters values (p_counter, v_now::date, v_meal, 1)
    on conflict (counter_id, meal_date, meal)
      do update set last_no = plate_counters.last_no + 1
    returning last_no into v_plate;

    insert into attendance (student_id, counter_id, meal_date, meal, plate_no)
    values (s.id, p_counter, v_now::date, v_meal, v_plate)
    returning * into a;
  end if;

  return jsonb_build_object('ok', true, 'name', s.name, 'photo', s.photo_url,
    'meal', a.meal, 'plate', a.plate_no, 'counter', a.counter_id,
    'scanned_at', a.scanned_at, 'server_now', now());
end $$;

-- Security
do $$ declare t text; begin
  foreach t in array array['messes','counters','counter_secrets','students','staff',
    'access_rules','meal_timings','menu','attendance','plate_counters'] loop
    execute format('alter table %I enable row level security', t);
    execute format('revoke all on %I from anon, authenticated', t);
  end loop;
end $$;

grant select on messes, counters, access_rules, attendance to authenticated;
grant select, insert, update, delete on students, staff, meal_timings, menu to authenticated;

create policy read_all on messes for select to authenticated using (true);
create policy read_all on counters for select to authenticated using (true);
create policy read_all on access_rules for select to authenticated using (true);
create policy read_all on meal_timings for select to authenticated using (true);
create policy read_all on menu for select to authenticated using (true);

create policy edit_timings on meal_timings for all to authenticated
  using (can_manage(mess_id, array['manager']))
  with check (can_manage(mess_id, array['manager']));
create policy edit_menu on menu for all to authenticated
  using (can_manage(mess_id, array['manager','staff']))
  with check (can_manage(mess_id, array['manager','staff']));

create policy read_students on students for select to authenticated
  using (email = my_email() or my_role() is not null);
create policy admin_students on students for all to authenticated
  using (my_role() = 'admin') with check (my_role() = 'admin');

create policy read_staff on staff for select to authenticated
  using (email = my_email() or my_role() = 'admin');
create policy admin_staff on staff for all to authenticated
  using (my_role() = 'admin') with check (my_role() = 'admin');

create policy read_attendance on attendance for select to authenticated using (
  student_id in (select id from students where email = my_email())
  or exists (select 1 from counters c where c.id = counter_id
             and can_manage(c.mess_id, array['manager','staff'])));

revoke execute on function qr_token(int, bigint) from public, anon, authenticated;
revoke execute on function get_counter_qr(int), scan_meal(int, text) from public, anon;
grant execute on function get_counter_qr(int), scan_meal(int, text) to authenticated;

-- Starting data
insert into messes values ('A'), ('B'), ('C'), ('D');

insert into counters (mess_id, name) values
  ('A','A-VVS'), ('A','A-BCH'), ('A','A-HJB'),
  ('B','B-VMH'), ('B','B-CVR'), ('B','B-JCB'),
  ('C','C'), ('D','D');
insert into counter_secrets (counter_id) select id from counters;

-- Each hostel can use any branch of its mess. APJ uses mess A.
insert into access_rules
select h.hostel, c.id
from (values ('VVS','A'), ('BCH','A'), ('HJB','A'), ('APJ','A'),
             ('VMH','B'), ('CVR','B'), ('JCB','B')) as h(hostel, mess)
join counters c on c.mess_id = h.mess;

insert into meal_timings
select m.id, t.day_type, t.meal, t.starts::time, t.ends::time
from messes m cross join (values
  ('weekday','breakfast','07:30','09:30'),
  ('weekday','lunch','12:30','14:30'),
  ('weekday','snacks','17:00','18:00'),
  ('weekday','dinner','19:30','21:30'),
  ('weekend','breakfast','09:00','10:00'),
  ('weekend','lunch','13:00','14:30'),
  ('weekend','snacks','17:00','18:00'),
  ('weekend','dinner','20:00','21:30')
) as t(day_type, meal, starts, ends);
