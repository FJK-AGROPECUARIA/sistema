-- Log de alterações: toda inclusão, alteração e exclusão nas tabelas do sistema (quem, quando, o que mudou)
create table if not exists public.log_alteracoes (
  id bigserial primary key,
  em timestamptz not null default now(),
  usuario_id uuid,
  usuario_nome text,
  sistema boolean not null default false,
  fazenda_id text,
  tabela text not null,
  registro_id text,
  acao text not null,            -- Incluiu / Alterou / Excluiu
  mudancas jsonb,                -- alteração: {campo: [antes, depois]}; inclusão: registro novo
  antes jsonb                    -- exclusão: registro como era
);
create index if not exists log_alt_em on public.log_alteracoes (em desc);
create index if not exists log_alt_tab on public.log_alteracoes (tabela, registro_id);
create index if not exists log_alt_usu on public.log_alteracoes (usuario_id);
alter table public.log_alteracoes enable row level security;
drop policy if exists log_alt_ler on public.log_alteracoes;
create policy log_alt_ler on public.log_alteracoes for select to authenticated using (public.eh_admin_acesso());
revoke insert, update, delete on public.log_alteracoes from anon, authenticated;
grant select on public.log_alteracoes to authenticated;

create or replace function public.log_trg() returns trigger language plpgsql security definer set search_path = public as $$
declare
  u uuid := auth.uid(); n text; o jsonb; nw jsonb; ch jsonb := '{}'::jsonb; k text;
  ign text[] := array['atualizado_em','sinc_em','visto_em','ultimo_acesso','ultimo_acesso_em','online_em','ultima_atividade','ultimo_uso','ultimo_ping','visto','online'];
  gr text[] := array['xml','foto','fotos','imagem','pfx'];
begin
  if TG_OP = 'INSERT' then nw := to_jsonb(NEW);
  elsif TG_OP = 'UPDATE' then o := to_jsonb(OLD); nw := to_jsonb(NEW);
  else o := to_jsonb(OLD); end if;
  if TG_OP = 'UPDATE' then
    for k in select jsonb_object_keys(nw) loop
      if not (k = any(ign)) and (o -> k) is distinct from (nw -> k) then
        if k = any(gr) then ch := ch || jsonb_build_object(k, jsonb_build_array('(arquivo)', '(alterado)'));
        else ch := ch || jsonb_build_object(k, jsonb_build_array(o -> k, nw -> k)); end if;
      end if;
    end loop;
    if ch = '{}'::jsonb then return null; end if;
  end if;
  if u is not null then select p.nome into n from public.perfis p where p.id = u; end if;
  insert into public.log_alteracoes (usuario_id, usuario_nome, sistema, fazenda_id, tabela, registro_id, acao, mudancas, antes)
  values (u, coalesce(n, case when u is null then 'Sistema' end), u is null, coalesce(nw, o) ->> 'fazenda_id', TG_TABLE_NAME,
    coalesce(coalesce(nw, o) ->> 'id', coalesce(nw, o) ->> 'emissor_id'),
    case TG_OP when 'INSERT' then 'Incluiu' when 'UPDATE' then 'Alterou' else 'Excluiu' end,
    case TG_OP when 'INSERT' then nw - gr when 'UPDATE' then ch end,
    case TG_OP when 'DELETE' then o - gr end);
  return null;
exception when others then return null; -- o log nunca impede a gravação
end $$;

-- liga o log em todas as tabelas, menos as técnicas/barulhentas
do $$ declare t text; begin
  for t in select table_name from information_schema.tables where table_schema = 'public' and table_type = 'BASE TABLE'
    and table_name not in ('log_alteracoes','certificados_a1','nfe_dist','sinc_excluidos','presenca','manejo_versoes','lancamento_lotes_antes')
  loop
    execute format('drop trigger if exists log_alt on public.%I', t);
    execute format('create trigger log_alt after insert or update or delete on public.%I for each row execute function public.log_trg()', t);
  end loop;
end $$;

-- guarda 2 anos de log
select cron.schedule('log-limpeza', '17 4 1 * *', $$delete from public.log_alteracoes where em < now() - interval '2 years'$$);
select count(*) as tabelas_com_log from pg_trigger where tgname = 'log_alt';
