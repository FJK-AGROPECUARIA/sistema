-- compras/vendas de gado: o usuário não grava direto na tabela; alterações passam por esta função (26/12/2026: + lancamento_id e lancamentos_ids)
CREATE OR REPLACE FUNCTION public.neg_editar(p_id uuid, p jsonb) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path TO 'public' AS $f$
begin
  if auth.uid() is null then raise exception 'não autenticado'; end if;
  update negociacoes_gado set
    data = coalesce(nullif(p->>'data','')::date, data),
    gta = case when p ? 'gta' then nullif(p->>'gta','') else gta end,
    documento = case when p ? 'documento' then nullif(p->>'documento','') else documento end,
    contraparte = case when p ? 'contraparte' then nullif(p->>'contraparte','') else contraparte end,
    observacao = case when p ? 'observacao' then nullif(p->>'observacao','') else observacao end,
    lancamento_id = case when p ? 'lancamento_id' then nullif(p->>'lancamento_id','')::uuid else lancamento_id end,
    lancamentos_ids = case when p ? 'lancamentos_ids' then (select coalesce(array_agg(x::uuid), '{}') from jsonb_array_elements_text(coalesce(nullif(p->'lancamentos_ids','null'::jsonb),'[]'::jsonb)) x) else lancamentos_ids end,
    dados = case when jsonb_typeof(p->'dados') = 'object' then coalesce(dados,'{}'::jsonb) || (p->'dados') else dados end
  where id = p_id;
end $f$;
