-- Juntar dois cadastros do mesmo animal (ex.: vaca que perdeu o brinco e foi cadastrada de novo).
-- Todo o histórico do cadastro de origem (antigo) passa para o de destino (atual); o de origem é apagado.
-- p: {origem, destino, data_nascimento: 'antigo'|'atual'|'AAAA-MM-DD' (opcional), data (dia do registro)}
create or replace function public.juntar_animais(p jsonb)
returns text
language plpgsql
security definer
set search_path to 'public'
as $function$
declare o animais%rowtype; d animais%rowtype; dn date; nEv int; nRep int; nCus int; nNeg int; nFil int; obs text;
begin
  select * into o from animais where id = (p->>'origem')::uuid for update;
  select * into d from animais where id = (p->>'destino')::uuid for update;
  if o.id is null or d.id is null then raise exception 'Animal não encontrado'; end if;
  if o.id = d.id then raise exception 'Escolha dois cadastros diferentes'; end if;
  if o.fazenda_id <> d.fazenda_id then raise exception 'Os dois cadastros precisam ser da mesma fazenda'; end if;
  if not pode_editar(d.fazenda_id) then raise exception 'Sem permissão para editar nesta fazenda'; end if;
  if coalesce(o.sexo,'') <> '' and coalesce(d.sexo,'') <> '' and o.sexo <> d.sexo then raise exception 'Os dois cadastros têm sexo diferente'; end if;

  -- a exclusão do cadastro antigo (se houve) deixa de valer: os dois são o mesmo animal ativo
  delete from eventos_animal where animal_id = o.id and operacao = 'Exclusão';
  update eventos_animal set animal_id = d.id where animal_id = o.id; get diagnostics nEv = row_count;
  update eventos_reprodutivos set animal_id = d.id where animal_id = o.id; get diagnostics nRep = row_count;
  update custos_animal set animal_id = d.id where animal_id = o.id; get diagnostics nCus = row_count;
  update negociacoes_itens set animal_id = d.id where animal_id = o.id; get diagnostics nNeg = row_count;
  update negociacoes_itens set animal_destino_id = d.id where animal_destino_id = o.id;
  -- filhos registrados com o brinco antigo como mãe passam para o brinco atual
  update animais set mae_brinco = d.brinco where fazenda_id = d.fazenda_id and upper(coalesce(mae_brinco,'')) = upper(o.brinco) and id <> d.id; get diagnostics nFil = row_count;

  dn := case coalesce(p->>'data_nascimento','antigo')
          when 'atual' then coalesce(d.data_nascimento, o.data_nascimento)
          when 'antigo' then coalesce(least(o.data_nascimento, d.data_nascimento), o.data_nascimento, d.data_nascimento)
          else (p->>'data_nascimento')::date end;
  obs := concat_ws(' / ', nullif(trim(coalesce(d.observacao,'')),''), case when coalesce(d.observacao,'') ilike '%BRINCO ANTERIOR: ' || o.brinco || '%' then null else 'BRINCO ANTERIOR: ' || o.brinco end);

  delete from animais where id = o.id;
  update animais set chip = coalesce(nullif(d.chip,''), nullif(o.chip,'')),
    data_nascimento = dn, raca = coalesce(nullif(d.raca,''), o.raca), mae_brinco = coalesce(nullif(d.mae_brinco,''), o.mae_brinco),
    pai = coalesce(nullif(d.pai,''), o.pai), observacao = obs,
    ordem_paricao = case when o.ordem_paricao = 'Multípara' or d.ordem_paricao = 'Multípara' then 'Multípara' else coalesce(d.ordem_paricao, o.ordem_paricao) end,
    n_partos = greatest(coalesce(d.n_partos,0), coalesce(o.n_partos,0)),
    tags = coalesce((select array_agg(distinct t) from unnest(coalesce(d.tags,'{}') || coalesce(o.tags,'{}')) t), '{}')
  where id = d.id;

  insert into eventos_animal (fazenda_id, animal_id, data, operacao, observacao, criado_por)
  values (d.fazenda_id, d.id, coalesce(nullif(p->>'data','')::date, current_date), 'Troca de brinco',
          'Cadastros juntados: brinco anterior ' || o.brinco || ' (mesmo animal) · histórico do ' || o.brinco || ' passado para o ' || d.brinco, auth.uid());

  return format('Juntados: %s → %s · %s lançamento(s), %s reprodutivo(s), %s custo(s), %s negociação(ões), %s filho(s)', o.brinco, d.brinco, nEv, nRep, nCus, nNeg, nFil);
end $function$;
grant execute on function public.juntar_animais(jsonb) to authenticated;
