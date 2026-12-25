// piscicultura — envia as despesas do centro de custo Piscicultura para o Gestão Piscicultura e busca de volta a situação.
// Publicar com a verificação de JWT desligada (o agendamento usa o token interno; a tela usa o login do administrador).
// A chave combinada com o outro sistema fica em Edge Functions > Secrets: PISC_CHAVE_ENVIO.
// Ações: processar (a cada minuto e pela tela) | testar (confere a ligação, sem enviar despesa)
import { createClient } from "npm:@supabase/supabase-js@2";
const H = { "content-type": "application/json", "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-cron" };
const resp = (o: unknown, st = 200) => new Response(JSON.stringify(o), { status: st, headers: H });
const adm = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });
const rpc = async (n: string, a: Record<string, unknown> = {}) => { const { data, error } = await adm.rpc(n, a); if (error) throw new Error(error.message); return data as any; };

async function chama(url: string, corpo: unknown) {
  const chave = Deno.env.get("PISC_CHAVE_ENVIO") || "";
  if (chave.length < 32) throw new Error("A chave PISC_CHAVE_ENVIO ainda não foi colocada no Supabase");
  const c = new AbortController(), t = setTimeout(() => c.abort(), 25000);
  try {
    const r = await fetch(url, { method: "POST", signal: c.signal, redirect: "error", headers: { "Content-Type": "application/json", "x-fjk-chave": chave }, body: JSON.stringify(corpo) });
    const j = await r.json().catch(() => null);
    if (!r.ok || !j?.ok) { const e: any = new Error(r.status === 401 ? "O Gestão Piscicultura não aceitou a chave: confira se é a mesma nos dois lados" : r.status === 404 ? "A função de recebimento ainda não está publicada no Gestão Piscicultura" : "Gestão Piscicultura: " + (j?.erro || "resposta " + r.status)); e.itens = j?.erros; throw e; }
    return j;
  } catch (e) { if ((e as Error).name === "AbortError") throw new Error("O Gestão Piscicultura demorou para responder"); throw e; } finally { clearTimeout(t); }
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: H });
  try {
    const b = await req.json().catch(() => ({}));
    const { data: cfg, error } = await adm.from("pisc_envio_cfg").select("*").eq("id", 1).single(); if (error) throw new Error(error.message);
    const cron = !!cfg.token && req.headers.get("x-cron") === cfg.token;
    if (!cron) {
      const tok = (req.headers.get("authorization") || "").replace(/^Bearer /i, "");
      const u = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: `Bearer ${tok}` } }, auth: { persistSession: false } });
      const { data: us } = await u.auth.getUser(tok); if (!us?.user) return resp({ erro: "Entre no sistema para continuar" }, 401);
      const { data: ok } = await u.rpc("eh_admin_acesso"); if (!ok) return resp({ erro: "Somente administrador" }, 403);
    }
    if (b.acao === "testar") { const r = await chama(cfg.url, { acao: "testar" }); return resp({ ok: true, sistema: r.sistema }); }
    if (b.acao !== "processar") return resp({ erro: "ação desconhecida" }, 400);
    if (cron) await rpc("pisc_apurar"); // pela tela, o pisc_tela já apurou
    let n = 0, erro = "";
    const fila: any[] = await rpc("pisc_fila", { p_limite: 200 });
    if (fila.length) {
      const h = new Map(fila.map((x) => [x.item.id, x.hash]));
      const manda = async (l: any[]) => { const r = await chama(cfg.url, { acao: "enviar", itens: l.map((x) => x.item) }); await rpc("pisc_enviado", { p_ok: true, p_itens: r.itens.map((x: any) => ({ ...x, hash: h.get(x.id) })) }); n += l.length; };
      const falhou = (l: any[], e: any) => rpc("pisc_enviado", { p_ok: false, p_itens: l.map((x) => ({ id: x.item.id, hash: x.hash, erro: (e.itens || []).find((z: any) => z.id === x.item.id)?.erro })), p_erro: String(e.message || e) });
      try { await manda(fila); } catch (e: any) {
        erro = String(e.message || e);
        if (e.itens) { // uma despesa com problema não segura as outras
          const ruim = new Set(e.itens.map((z: any) => z.id)), mal = fila.filter((x) => ruim.has(x.item.id)), bom = fila.filter((x) => !ruim.has(x.item.id));
          await falhou(mal, e); if (bom.length) try { await manda(bom); } catch (e2) { await falhou(bom, e2); }
        } else await falhou(fila, e);
      }
    }
    const { count } = await adm.from("pisc_envios").select("id", { count: "exact", head: true }).not("hash_enviado", "is", null);
    if (count && !erro) try { const s = await chama(cfg.url, { acao: "situacao", desde: cfg.situacao_ate }); if (s.itens.length) await rpc("pisc_situacoes", { p_itens: s.itens }); } catch (e) { erro = String((e as Error).message || e); await rpc("pisc_enviado", { p_ok: false, p_itens: [], p_erro: erro }); }
    return resp({ ok: !erro, enviadas: n, ...(erro ? { erro } : {}) });
  } catch (e) { return resp({ erro: String((e as Error).message || e) }, 500); }
});
