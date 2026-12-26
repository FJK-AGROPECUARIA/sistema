-- Envio das despesas do centro de custo Piscicultura para o Gestão Piscicultura (outro Supabase).
-- Só acrescenta: 2 tabelas próprias e funções pisc_*. Não altera nenhum lançamento do financeiro.
-- Nasce DESLIGADO (pisc_envio_cfg.ativo = false): nada sai até o administrador ligar ou enviar pela tela.

create table if not exists public.pisc_envio_cfg (
  id int primary key default 1 check (id = 1),
  ativo boolean not null default false,
  inicio date not null default '2000-01-01',              -- aparecem na lista as despesas com emissão a partir desta data (todas)
  centro text not null default 'PISCICULTURA',            -- centros de custo cujo nome contém este texto
  url text not null default 'https://ktmrivvqglueivjpqpdq.supabase.co/functions/v1/receber-despesas-fjk',
  token text not null default replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''), -- só para o agendamento interno
  situacao_ate timestamptz, ultima_em timestamptz, ultimo_erro text, atualizado_por text, atualizado_em timestamptz default now()
);
insert into public.pisc_envio_cfg (id) values (1) on conflict do nothing;
-- o automático só leva o que for lançado depois de ligado; o que já existia é enviado à mão pela tela
alter table public.pisc_envio_cfg add column if not exists ligado_em timestamptz;
alter table public.pisc_envio_cfg alter column inicio set default '2000-01-01';
update public.pisc_envio_cfg set inicio = '2000-01-01', ligado_em = case when ativo then coalesce(ligado_em, now()) else ligado_em end where id = 1;

create table if not exists public.pisc_envios (
  id text primary key,                                    -- chave da operação (grupo do lançamento)
  dados jsonb not null,                                   -- o que vale hoje no financeiro
  hash text not null, visto_hash text,                    -- visto_hash: versão conferida duas vezes seguidas (evita pegar uma edição pela metade)
  excluido boolean not null default false,
  hash_enviado text,                                      -- última versão aceita do outro lado (null = nunca enviada)
  liberado boolean not null default false,                -- marcada para enviar mesmo com o envio automático desligado
  situacao text, motivo text, alteracao text, decidido_por text, decidido_em timestamptz,
  tentativas int not null default 0, erro text, enviado_em timestamptz, criado_em timestamptz not null default now(), atualizado_em timestamptz not null default now()
);
alter table public.pisc_envio_cfg enable row level security;
alter table public.pisc_envios enable row level security;
revoke all on public.pisc_envio_cfg, public.pisc_envios from anon, authenticated;
grant select, insert, update, delete on public.pisc_envio_cfg, public.pisc_envios to service_role;

create or replace function public.pisc_norm(t text) returns text language sql immutable as $$
  select upper(translate(coalesce(t,''), 'áàâãäéèêëíìîïóòôõöúùûüçÁÀÂÃÄÉÈÊËÍÌÎÏÓÒÔÕÖÚÙÛÜÇ', 'aaaaaeeeeiiiiooooouuuucAAAAAEEEEIIIIOOOOOUUUUC')) $$;
create or replace function public.pisc_brl(v numeric) returns text language sql immutable as $$
  select translate(to_char(coalesce(v,0), 'FM999,999,999,990.00'), ',.', '.,') $$;

-- despesas que valem hoje: uma linha por operação, só com a parte da Piscicultura (mesmo agrupamento da tela Compras e pagamentos)
create or replace function public.pisc_atuais() returns table (id text, dados jsonb)
language sql stable security definer set search_path to 'public' as $$
  with cfg as (select * from pisc_envio_cfg where pisc_envio_cfg.id = 1),
  l0 as (select to_jsonb(l) j from lancamentos_financeiros l, cfg where l.tipo = 'Pagar' and coalesce(l.data_emissao::text, l.vencimento::text) >= cfg.inicio::text
         and coalesce(l.tipo_documento,'') <> 'Previsão'),
  l1 as (select j, coalesce(nullif(split_part(coalesce(j->>'parcela',''),'/',2),''),'1') nt,
           coalesce(nullif(regexp_replace(split_part(coalesce(j->>'parcela','1'),'/',1),'\D','','g'),''),'1')::int np,
           coalesce((j->>'valor')::numeric,0) v from l0),
  l2 as (select *, case when coalesce(j->>'grupo','') <> '' then j->>'grupo' when coalesce(j->>'id_origem','') <> '' and nt = '1' then 'id-' || (j->>'id')
           else 'op-' || md5(concat_ws('|', j->>'operacao', j->>'pessoa', j->>'documento', j->>'data_emissao', nt)) end k,
           pisc_norm(j->>'centro_custo') like '%' || pisc_norm((select centro from cfg)) || '%' meu,
           -- linha antiga com dois centros de custo escritos juntos: não dá para saber quanto é da Piscicultura
           pisc_norm(j->>'centro_custo') like '%' || pisc_norm((select centro from cfg)) || '%' and exists (select 1 from regexp_split_to_table(coalesce(j->>'centro_custo',''), ',\s+') cc where cc <> '' and pisc_norm(cc) not like '%' || pisc_norm((select centro from cfg)) || '%') junto from l1),
  parc as (select k, np, min(j->>'vencimento') ven, sum(v) v from l2 where meu group by k, np),
  ptx as (select k, count(*) n, case when count(*) = 1 then 'VENC. ' || to_char(min(ven)::date,'DD/MM/YYYY')
            when max(v) - min(v) <= 0.05 then 'PARCELADO EM ' || count(*) || 'X DE R$ ' || pisc_brl(min(v)) || ' - VENC. ' || string_agg(to_char(ven::date,'DD/MM/YYYY'), ', ' order by np)
            else 'PARCELADO EM ' || count(*) || 'X - ' || string_agg('R$ ' || pisc_brl(v) || ' EM ' || to_char(ven::date,'DD/MM/YYYY'), ', ' order by np) end t from parc group by k),
  op as (select k, round(sum(v) filter (where meu),2) valor, round(sum(v),2) total, bool_or(junto) junto,
      (array_agg(j order by np, (j->>'observacao' ~* 'saldo do pagamento parcial') nulls first, j->>'id'))[1] r,
      (select string_agg(distinct z, ' / ') from unnest(array_agg(j->>'plano_conta') filter (where meu)) z where z <> '') planos,
      (select string_agg(distinct z, ' / ') from unnest(array_agg(j->>'centro_custo') filter (where meu)) z) centros,
      (select string_agg(distinct z, ' / ') from unnest(array_agg(j->>'obs_rateio') filter (where meu)) z where z <> '') obsr,
      (array_agg(j->'itens') filter (where jsonb_typeof(j->'itens') = 'array' and j->'itens' <> '[]'::jsonb))[1] itens
    from l2 group by k having bool_or(meu))
  select op.k, jsonb_build_object('valor', valor, 'valor_nota', total, 'data_emissao', left(coalesce(r->>'data_emissao', r->>'vencimento'),10),
    'fornecedor', upper(r->>'pessoa'), 'fornecedor_doc', (select p.cpf_cnpj from pessoas p where p.nome = r->>'pessoa' and coalesce(p.cpf_cnpj,'') <> '' limit 1),
    'tipo_documento', r->>'tipo_documento', 'documento', r->>'documento', 'numero_pedido', r->>'numero_pedido', 'operacao', r->>'operacao', 'plano_contas', planos, 'centro_custo', centros,
    'fazenda', (select f.nome from fazendas f where f.id::text = r->>'fazenda_ref_id'),
    'observacao', left(nullif(concat_ws(' · ', nullif(trim(regexp_replace(coalesce(r->>'observacao',''), '\s*\(saldo do pagamento parcial[^)]*\)', '', 'gi')),''), obsr),''), 2000),
    'parcelamento', ptx.t, 'sem_rateio', junto,
    'itens', coalesce((select jsonb_agg(jsonb_build_object('produto', i->>'produto', 'quantidade', i->'quantidade', 'unidade', (select pr.unidade from produtos pr where pr.id::text = i->>'produto_id'), 'valor', i->'total')) from jsonb_array_elements(itens) i), '[]'::jsonb))
  from op join ptx on ptx.k = op.k where valor > 0 $$;

-- compara o financeiro com o que já foi visto/enviado
create or replace function public.pisc_apurar() returns void language plpgsql security definer set search_path to 'public' as $$
begin
  perform pg_advisory_xact_lock(hashtext('pisc_envio'));
  create temp table if not exists _pisc_at (id text primary key, dados jsonb, h text) on commit drop;
  truncate _pisc_at;
  insert into _pisc_at select a.id, a.dados, md5(a.dados::text) from pisc_atuais() a;
  -- conta antiga que mudou de chave ao ser editada continua sendo a mesma: não vira lançamento novo para o automático; se já tinha ido, vai de novo no lugar dela
  insert into pisc_envios (id, dados, hash, criado_em, liberado)
    select a.id, a.dados, a.h, coalesce(v.em, now()), coalesce(v.foi, false) from _pisc_at a left join lateral (
      select min(o.criado_em) em, bool_or(o.hash_enviado is not null) foi from pisc_envios o where not o.excluido and not exists (select 1 from _pisc_at z where z.id = o.id)
        and o.dados->>'fornecedor' = a.dados->>'fornecedor' and (o.dados->>'valor_nota' = a.dados->>'valor_nota' or (coalesce(o.dados->>'documento','') <> '' and o.dados->>'documento' = a.dados->>'documento'))) v on true
    on conflict (id) do nothing;
  -- igual à rodada anterior: conferida. mudou: guarda e espera a próxima
  update pisc_envios e set visto_hash = e.hash from _pisc_at a where a.id = e.id and not e.excluido and a.h = e.hash and e.visto_hash is distinct from e.hash and e.atualizado_em < now();
  update pisc_envios e set dados = a.dados, hash = a.h, excluido = false, visto_hash = null, tentativas = 0, erro = null, atualizado_em = now()
    from _pisc_at a where a.id = e.id and (e.excluido or a.h <> e.hash);
  -- saiu do financeiro (ou do centro de custo)
  update pisc_envios e set visto_hash = e.hash where e.excluido and e.visto_hash is distinct from e.hash and not exists (select 1 from _pisc_at a where a.id = e.id);
  update pisc_envios e set excluido = true, hash = 'excluido', visto_hash = null, tentativas = 0, erro = null, atualizado_em = now()
    where not e.excluido and not exists (select 1 from _pisc_at a where a.id = e.id);
  -- nunca foi enviada e já não existe: não interessa ao outro lado
  delete from pisc_envios where excluido and hash_enviado is null;
end $$;

-- o que está na vez de enviar. p_so_liberado: envio automático desligado, só as escolhidas na tela (e as que já foram, para manter igual)
create or replace function public.pisc_fila(p_limite int default 200) returns jsonb language sql stable security definer set search_path to 'public' as $$
  with cfg as (select ativo, ligado_em from pisc_envio_cfg where id = 1),
  f as (select e.* from pisc_envios e, cfg where e.visto_hash = e.hash and e.hash_enviado is distinct from e.hash and (e.excluido or coalesce(e.dados->>'sem_rateio','') <> 'true') and ((cfg.ativo and e.criado_em >= cfg.ligado_em) or e.liberado or e.hash_enviado is not null)
        and (e.tentativas = 0 or e.atualizado_em < now() - make_interval(mins => least(60, power(2, least(e.tentativas,6))::int)))
        order by e.excluido, e.criado_em, e.id limit p_limite)
  select coalesce(jsonb_agg(jsonb_build_object('hash', f.hash, 'item', case when f.excluido then jsonb_build_object('id', f.id, 'excluido', true)
    else (f.dados - 'numero_pedido' - 'sem_rateio') || jsonb_build_object('id', f.id) || case when f.hash_enviado is null and s.ids is not null then jsonb_build_object('substitui', s.ids) else '{}'::jsonb end end) order by f.excluido, f.criado_em, f.id), '[]'::jsonb)
  from f left join lateral ( -- unificação: pedidos já enviados que saíram e viraram esta nota
    select jsonb_agg(o.id order by o.id) ids from pisc_envios o where not f.excluido and f.dados->>'observacao' ilike 'Unificação de %' and o.excluido and o.hash_enviado is distinct from 'excluido'
      and o.dados->>'fornecedor' = f.dados->>'fornecedor' and coalesce(o.dados->>'documento','') <> ''
      and exists (select 1 from regexp_split_to_table(coalesce(f.dados->>'numero_pedido', f.dados->>'documento', ''), '\s*,\s*') d where d = o.dados->>'documento')) s on true $$;

create or replace function public.pisc_enviado(p_ok boolean, p_itens jsonb, p_erro text default null) returns void language plpgsql security definer set search_path to 'public' as $$
begin
  if p_ok then
    update pisc_envios e set hash_enviado = x->>'hash', situacao = coalesce(x->>'status', e.situacao), liberado = false, tentativas = 0, erro = null, enviado_em = now(), atualizado_em = now()
      from jsonb_array_elements(p_itens) x where e.id = x->>'id';
  else
    update pisc_envios e set tentativas = e.tentativas + 1, erro = left(coalesce(x->>'erro', p_erro), 400), atualizado_em = now() from jsonb_array_elements(p_itens) x where e.id = x->>'id' and e.hash = x->>'hash';
  end if;
  update pisc_envio_cfg set ultima_em = now(), ultimo_erro = case when p_ok then null else left(p_erro, 400) end where id = 1;
end $$;

create or replace function public.pisc_situacoes(p_itens jsonb) returns void language plpgsql security definer set search_path to 'public' as $$
begin
  update pisc_envios e set situacao = x->>'status', motivo = x->>'motivo', alteracao = x->>'alteracao', decidido_por = x->>'decidido_por', decidido_em = (x->>'decidido_em')::timestamptz
    from jsonb_array_elements(p_itens) x where e.id = x->>'id';
  update pisc_envio_cfg set situacao_ate = greatest(situacao_ate, (select max((x->>'atualizado_em')::timestamptz) from jsonb_array_elements(p_itens) x)), ultima_em = now(), ultimo_erro = null where id = 1;
end $$;

-- ---------- tela (só administrador) ----------
create or replace function public.pisc_tela() returns jsonb language plpgsql security definer set search_path to 'public' as $$
begin
  if not coalesce(public.eh_admin_acesso(), false) then raise exception 'Somente o administrador acessa os envios da Piscicultura'; end if;
  perform pisc_apurar();
  return (select jsonb_build_object('ativo', c.ativo, 'inicio', c.inicio, 'ligado_em', c.ligado_em, 'ultima_em', c.ultima_em, 'ultimo_erro', c.ultimo_erro,
    'linhas', (select coalesce(jsonb_agg(jsonb_build_object('id', e.id, 'dados', e.dados, 'excluido', e.excluido, 'enviada', e.hash_enviado is not null, 'em_dia', e.hash_enviado is not distinct from e.hash,
      'liberado', e.liberado, 'situacao', e.situacao, 'motivo', e.motivo, 'alteracao', e.alteracao, 'decidido_por', e.decidido_por, 'decidido_em', e.decidido_em, 'erro', e.erro, 'enviado_em', e.enviado_em)), '[]'::jsonb) from pisc_envios e))
    from pisc_envio_cfg c where c.id = 1);
end $$;
create or replace function public.pisc_ligar(p_ativo boolean) returns void language plpgsql security definer set search_path to 'public' as $$
begin
  if not coalesce(public.eh_admin_acesso(), false) then raise exception 'Somente o administrador liga ou desliga o envio'; end if;
  perform pisc_apurar(); -- tudo o que já existe fica registrado antes: só o que vier depois vai sozinho
  update pisc_envio_cfg set ativo = p_ativo, ligado_em = case when p_ativo and not ativo then clock_timestamp() else ligado_em end, atualizado_por = auth.uid()::text, atualizado_em = now() where id = 1;
end $$;
create or replace function public.pisc_liberar(p_ids text[]) returns int language plpgsql security definer set search_path to 'public' as $$
declare n int;
begin
  if not coalesce(public.eh_admin_acesso(), false) then raise exception 'Somente o administrador envia para a Piscicultura'; end if;
  update pisc_envios set liberado = true, tentativas = 0, erro = null, visto_hash = hash where id = any(p_ids) and hash_enviado is distinct from hash and coalesce(dados->>'sem_rateio','') <> 'true'; get diagnostics n = row_count; return n;
end $$;

do $$ declare f text; begin
  foreach f in array array['pisc_atuais()','pisc_apurar()','pisc_fila(int)','pisc_enviado(boolean,jsonb,text)','pisc_situacoes(jsonb)','pisc_norm(text)','pisc_brl(numeric)'] loop
    execute format('revoke all on function public.%s from public, anon, authenticated', f); execute format('grant execute on function public.%s to service_role', f); end loop;
  foreach f in array array['pisc_tela()','pisc_ligar(boolean)','pisc_liberar(text[])'] loop
    execute format('revoke all on function public.%s from public, anon', f); execute format('grant execute on function public.%s to authenticated', f); end loop;
end $$;
notify pgrst, 'reload schema';
