-- Smart Workspace [P2]: Bảng chống gửi trùng thông báo + Lịch Cron mỗi 5 phút
create table if not exists public.notification_logs (
  user_id uuid not null references auth.users(id) on delete cascade,
  task_id text not null,
  marker text not null,
  sent_at timestamptz default now(),
  primary key (user_id, task_id, marker)
);

alter table public.notification_logs enable row level security;

drop policy if exists "notification_logs_own" on public.notification_logs;
create policy "notification_logs_own" on public.notification_logs
  for select using (auth.uid() = user_id);

-- Bật pg_cron & pg_net để gọi Edge Function định kỳ mỗi 5 phút
create extension if not exists pg_cron with schema extensions;
create extension if not exists pg_net with schema extensions;

-- Lưu ý: Thay YOUR_CRON_SECRET bên dưới trùng với Secret CRON_SECRET bạn đặt trong Edge Function Secrets
-- (Chạy 1 lần trong Supabase SQL Editor sau khi deploy xong Edge Function "send-reminders")
/*
select cron.unschedule('smart-workspace-webpush-5m')
where exists (select 1 from cron.job where jobname = 'smart-workspace-webpush-5m');

select cron.schedule(
  'smart-workspace-webpush-5m',
  '*/5 * * * *',
  $$
  select net.http_post(
    url := 'https://kliyuovfxoehjngwklto.supabase.co/functions/v1/send-reminders',
    headers := jsonb_build_object(
      'Content-Type', 'application/json',
      'x-cron-secret', 'YOUR_CRON_SECRET'
    ),
    body := '{}'::jsonb
  );
  $$
);
*/
