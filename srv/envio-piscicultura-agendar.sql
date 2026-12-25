-- Rodar DEPOIS de publicar a Edge Function "piscicultura". Chama a função a cada minuto; com o envio desligado e nada escolhido, ela não envia nada.
create extension if not exists pg_cron;
create extension if not exists pg_net with schema extensions;
select cron.schedule('envio-piscicultura', '* * * * *', $$
  select net.http_post(url := 'https://jmdjoofjetjcwhpfgyiv.supabase.co/functions/v1/piscicultura', body := '{"acao":"processar"}'::jsonb,
    headers := jsonb_build_object('Content-Type','application/json','x-cron',(select token from public.pisc_envio_cfg where id = 1)), timeout_milliseconds := 50000) $$);
