// Notas fiscais pela SEFAZ (Distribuição DF-e) com o certificado A1 de cada emissor.
// ações: salvar (certificado), capturar (agendado ou manual), situacao (🔍 de uma nota), conferir (notas dos últimos 31 dias; agendado nos dias 1 e 15), status
import forge from "npm:node-forge@1.3.1";
import { createClient } from "npm:@supabase/supabase-js@2";
import { unzipSync } from "npm:fflate@0.8.2";

const H = { "content-type": "application/json", "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-cron" };
const URL_DIST = "https://www1.nfe.fazenda.gov.br/NFeDistribuicaoDFe/NFeDistribuicaoDFe.asmx";
const URL_EVT = "https://www1.nfe.fazenda.gov.br/NFeRecepcaoEvento4/NFeRecepcaoEvento4.asmx";
const UF_AUTOR = "15"; // Pará
const adm = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });
const resp = (o: unknown, st = 200) => new Response(JSON.stringify(o), { status: st, headers: H });
const so = (s: string) => String(s || "").replace(/\D/g, "");
const b64 = (u: Uint8Array) => { let s = ""; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000)); return btoa(s); };
const ub64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

// ---------- guarda do certificado (AES-GCM com a chave secreta do servidor) ----------
async function chave() { return crypto.subtle.importKey("raw", ub64(Deno.env.get("NFE_CERT_KEY")!), "AES-GCM", false, ["encrypt", "decrypt"]); }
async function cifra(txt: string) { const iv = crypto.getRandomValues(new Uint8Array(12)); const c = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await chave(), new TextEncoder().encode(txt))); return { enc: b64(c), iv: b64(iv) }; }
async function decifra(enc: string, iv: string) { return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: ub64(iv) }, await chave(), ub64(enc))); }

// leitor de PKCS#12 próprio: aceita os certificados novos (PBES2 / AES-256 / PBKDF2-SHA256) e os antigos (3DES / RC2)
const A = forge.asn1, OID = (n: any) => A.derToOid(n.value);
const bytesU8 = (b: string) => Uint8Array.from(b, (c) => c.charCodeAt(0));
const u8Bytes = (u: Uint8Array) => { let s = ""; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000)); return s; };
async function decifraAlg(alg: any, dados: string, senha: string): Promise<string> {
  const oid = OID(alg.value[0]);
  if (oid === "1.2.840.113549.1.5.13") { // PBES2
    const kdf = alg.value[1].value[0], enc = alg.value[1].value[1], kp = kdf.value[1].value;
    const salt = bytesU8(kp[0].value), iter = parseInt(forge.util.bytesToHex(kp[1].value), 16);
    let prf = "SHA-1"; for (const x of kp.slice(2)) if (x.type === A.Type.SEQUENCE) { const po = OID(x.value[0]); prf = po === "1.2.840.113549.2.9" ? "SHA-256" : po === "1.2.840.113549.2.10" ? "SHA-384" : po === "1.2.840.113549.2.11" ? "SHA-512" : "SHA-1"; }
    const eo = OID(enc.value[0]), iv = bytesU8(enc.value[1].value);
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(senha), "PBKDF2", false, ["deriveBits"]);
    if (eo === "1.2.840.113549.3.7") { const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: iter, hash: prf }, base, 192));
      const d = forge.cipher.createDecipher("3DES-CBC", u8Bytes(bits)); d.start({ iv: u8Bytes(iv) }); d.update(forge.util.createBuffer(dados)); if (!d.finish()) throw new Error("senha"); return d.output.getBytes(); }
    const len = eo.endsWith(".42") ? 256 : eo.endsWith(".22") ? 192 : 128;
    const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: iter, hash: prf }, base, len);
    const k = await crypto.subtle.importKey("raw", bits, "AES-CBC", false, ["decrypt"]);
    try { return u8Bytes(new Uint8Array(await crypto.subtle.decrypt({ name: "AES-CBC", iv }, k, bytesU8(dados)))); } catch (_) { throw new Error("senha"); }
  }
  const c = (forge as any).pbe.getCipher(oid, alg.value[1], senha); c.update(forge.util.createBuffer(dados)); if (!c.finish()) throw new Error("senha"); return c.output.getBytes();
}
async function abrePfx(pfxB64: string, senha: string) { try { return abrePfxForge(pfxB64, senha); } catch (_) { return await abrePfxProprio(pfxB64, senha); } }
function abrePfxForge(pfxB64: string, senha: string) {
  const p12 = forge.pkcs12.pkcs12FromAsn1(A.fromDer(forge.util.decode64(pfxB64)), false, senha);
  const kb = [...(p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[forge.pki.oids.pkcs8ShroudedKeyBag] || []), ...(p12.getBags({ bagType: forge.pki.oids.keyBag })[forge.pki.oids.keyBag] || [])];
  const certs = (p12.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag] || []).map((b: any) => b.cert).filter(Boolean);
  return monta(kb[0]?.key, certs);
}
async function abrePfxProprio(pfxB64: string, senha: string) {
  const pfx = A.fromDer(forge.util.decode64(pfxB64)); const authSafe = pfx.value[1];
  let cont = authSafe.value[1].value[0]; let raw = cont.composed ? cont.value.map((x: any) => x.value).join("") : cont.value;
  const seq = A.fromDer(raw); const keys: any[] = [], certs: any[] = [];
  const bags = async (sc: any) => { for (const b of sc.value) { const id = OID(b.value[0]), v = b.value[1].value[0];
    if (id === "1.2.840.113549.1.12.10.1.1") keys.push(forge.pki.privateKeyFromAsn1(v));
    else if (id === "1.2.840.113549.1.12.10.1.2") { const der = await decifraAlg(v.value[0], v.value[1].value, senha); keys.push(forge.pki.privateKeyFromAsn1(A.fromDer(der))); }
    else if (id === "1.2.840.113549.1.12.10.1.3") { const o = v.value[1].value[0]; const d = o.composed ? o.value.map((x: any) => x.value).join("") : o.value; try { certs.push(forge.pki.certificateFromAsn1(A.fromDer(d))); } catch (_) { /* certificado com algoritmo que o leitor não conhece: ignora */ } } } };
  for (const ci of seq.value) { const t = OID(ci.value[0]);
    if (t === "1.2.840.113549.1.7.1") { const o = ci.value[1].value[0]; await bags(A.fromDer(o.composed ? o.value.map((x: any) => x.value).join("") : o.value)); }
    else if (t === "1.2.840.113549.1.7.6") { const eci = ci.value[1].value[0].value[1]; const alg = eci.value[1]; const ec = eci.value[2]; const dados = ec.composed ? ec.value.map((x: any) => x.value).join("") : ec.value;
      await bags(A.fromDer(await decifraAlg(alg, dados, senha))); } }
  return monta(keys[0], certs);
}
function monta(key: any, certs: any[]) {
  if (!key) throw new Error("O arquivo não tem a chave privada");
  const mod = (key as any).n.toString(16); const cert = certs.find((c: any) => c.publicKey?.n?.toString(16) === mod) || certs[0]; if (!cert) throw new Error("O arquivo não tem o certificado");
  const cn = cert.subject.getField("CN")?.value || ""; const doc = so((cn.split(":")[1] || "")) || so(cn);
  const pem = (c: any) => forge.pki.certificateToPem(c).replace(/\r/g, "");
  return { key, cert, cn, doc, validade: cert.validity.notAfter.toISOString().slice(0, 10),
    certPem: pem(cert) + certs.filter((c: any) => c !== cert).map(pem).join(""),
    keyPem: forge.pki.privateKeyInfoToPem(forge.pki.wrapRsaPrivateKey(forge.pki.privateKeyToAsn1(key))).replace(/\r/g, "") };
}
async function certDo(emissorId: string) {
  const { data: c } = await adm.from("certificados_a1").select("*").eq("emissor_id", emissorId).maybeSingle(); if (!c) throw new Error("Certificado não enviado");
  const g = JSON.parse(await decifra(c.enc, c.iv)); return await abrePfx(g.pfx, g.senha);
}

// ---------- SOAP ----------
// a SEFAZ pede o certificado no meio da conexão (renegociação TLS), o que o servidor de funções não faz;
// por isso a chamada sai do banco (libcurl/OpenSSL), pela função nfe_soap, só acessível ao servidor
async function soap(url: string, action: string, body: string, C: any) {
  const env = `<?xml version="1.0" encoding="utf-8"?><soap12:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap12="http://www.w3.org/2003/05/soap-envelope"><soap12:Body>${body}</soap12:Body></soap12:Envelope>`;
  const { data, error } = await adm.rpc("nfe_soap", { p_url: url, p_action: action, p_body: env, p_cert: C.certPem, p_key: C.keyPem });
  if (error) throw new Error("falha ao chamar a SEFAZ: " + error.message);
  if (data?.erro) throw new Error("SEFAZ: " + data.erro);
  const t = String(data?.body || ""); if (data?.status >= 400 && !/<soap/i.test(t)) throw new Error(`SEFAZ respondeu ${data.status}`); return t;
}
// pelo banco (aceita a renegociação TLS de algumas SEFAZ, ex.: SP e GO), conferindo o servidor com a cadeia ICP-Brasil
async function soapCA(url: string, action: string, body: string, C: any) {
  const env = `<?xml version="1.0" encoding="utf-8"?><soap12:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap12="http://www.w3.org/2003/05/soap-envelope"><soap12:Body>${body}</soap12:Body></soap12:Envelope>`;
  const { data, error } = await adm.rpc("nfe_soap_ca", { p_url: url, p_action: action, p_body: env, p_cert: C.certPem, p_key: C.keyPem, p_ca: (await acsICP()).join("\n") });
  if (error) throw new Error("falha ao chamar a SEFAZ: " + error.message);
  if (data?.erro) throw new Error("SEFAZ: " + data.erro);
  const t = String(data?.body || ""); if (data?.status >= 400 && !/<soap/i.test(t)) throw new Error(`SEFAZ respondeu ${data.status}`); return t;
}
// Serviço de eventos (ciência): o servidor www.nfe.fazenda.gov.br usa a cadeia ICP-Brasil, que não vem nas listas comuns
// de autoridades. A cadeia oficial é baixada do repositório da ICP-Brasil (acraiz.icpbrasil.gov.br, conexão conferida)
// e usada para conferir o servidor da SEFAZ; nenhuma conferência de segurança é desligada.
let ACS: string[] | null = null;
async function acsICP() {
  if (ACS) return ACS;
  const r = await fetch("https://acraiz.icpbrasil.gov.br/credenciadas/CertificadosAC-ICP-Brasil/ACcompactado.zip");
  if (!r.ok) throw new Error("não consegui baixar a cadeia ICP-Brasil (" + r.status + ")");
  const fs = unzipSync(new Uint8Array(await r.arrayBuffer())); const out: string[] = [];
  for (const [nome, d] of Object.entries(fs)) { if (!/\.(crt|cer|pem)$/i.test(nome)) continue; const t = new TextDecoder().decode(d);
    if (t.includes("-----BEGIN CERTIFICATE-----")) out.push(...(t.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || []));
    else out.push("-----BEGIN CERTIFICATE-----\n" + (b64(d).match(/.{1,64}/g) || []).join("\n") + "\n-----END CERTIFICATE-----"); }
  if (!out.length) throw new Error("cadeia ICP-Brasil vazia"); ACS = out; return out;
}
async function soapEvt(url: string, action: string, body: string, C: any) {
  const env = `<?xml version="1.0" encoding="utf-8"?><soap12:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap12="http://www.w3.org/2003/05/soap-envelope"><soap12:Body>${body}</soap12:Body></soap12:Envelope>`;
  // @ts-ignore Deno
  const client = Deno.createHttpClient({ cert: C.certPem.replace(/\r/g, ""), key: C.keyPem.replace(/\r/g, ""), caCerts: await acsICP(), http2: false });
  try { const r = await fetch(url, { method: "POST", client, headers: { "Content-Type": `application/soap+xml; charset=utf-8; action="${action}"` }, body: env } as any);
    const t = await r.text(); if (r.status >= 400 && !/<soap/i.test(t)) throw new Error(`SEFAZ respondeu ${r.status}`); return t; } finally { client.close(); }
}
const tag = (x: string, t: string) => { const m = x.match(new RegExp(`<(?:\\w+:)?${t}\\b[^>]*>([\\s\\S]*?)</(?:\\w+:)?${t}>`)); return m ? m[1].trim() : ""; };
const docTag = (doc: string) => doc.length === 14 ? `<CNPJ>${doc}</CNPJ>` : `<CPF>${doc}</CPF>`;
async function gunzip(s: string) { const ds = new DecompressionStream("gzip"); const st = new Blob([ub64(s)]).stream().pipeThrough(ds); return await new Response(st).text(); }
const dataBR = (d: string) => (d || "").slice(0, 10) || null;

// ---------- assinatura do evento (XMLDSig, RSA-SHA1, C14N) ----------
function assina(xmlInf: string, id: string, C: any) {
  const md = forge.md.sha1.create(); md.update(xmlInf, "utf8"); const dig = forge.util.encode64(md.digest().bytes());
  const si = `<SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></CanonicalizationMethod><SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"></SignatureMethod><Reference URI="#${id}"><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></Transform><Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></Transform></Transforms><DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"></DigestMethod><DigestValue>${dig}</DigestValue></Reference></SignedInfo>`;
  const m2 = forge.md.sha1.create(); m2.update(si, "utf8"); const sig = forge.util.encode64(C.key.sign(m2));
  const certB64 = forge.util.encode64(forge.asn1.toDer(forge.pki.certificateToAsn1(C.cert)).getBytes());
  return `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">${si.replace(' xmlns="http://www.w3.org/2000/09/xmldsig#"', "")}<SignatureValue>${sig}</SignatureValue><KeyInfo><X509Data><X509Certificate>${certB64}</X509Certificate></X509Data></KeyInfo></Signature>`;
}
async function ciencia(chave: string, doc: string, C: any) {
  const id = `ID210210${chave}01`; const agora = new Date(Date.now() - 3 * 3600e3).toISOString().slice(0, 19) + "-03:00";
  const inf = `<infEvento Id="${id}"><cOrgao>91</cOrgao><tpAmb>1</tpAmb>${docTag(doc)}<chNFe>${chave}</chNFe><dhEvento>${agora}</dhEvento><tpEvento>210210</tpEvento><nSeqEvento>1</nSeqEvento><verEvento>1.00</verEvento><detEvento versao="1.00"><descEvento>Ciencia da Operacao</descEvento></detEvento></infEvento>`;
  const infC14n = inf.replace("<infEvento ", '<infEvento xmlns="http://www.portalfiscal.inf.br/nfe" ');
  const env = `<envEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><idLote>${Date.now().toString().slice(-15)}</idLote><evento versao="1.00">${inf}${assina(infC14n, id, C)}</evento></envEvento>`;
  const t = await soap(URL_EVT, "http://www.portalfiscal.inf.br/nfe/wsdl/NFeRecepcaoEvento4/nfeRecepcaoEventoNF", `<nfeDadosMsg xmlns="http://www.portalfiscal.inf.br/nfe/wsdl/NFeRecepcaoEvento4">${env}</nfeDadosMsg>`, C);
  const ret = tag(t, "retEvento") || t; const cs = tag(ret, "cStat"); return { ok: cs === "135" || cs === "573" || cs === "136", cStat: cs, motivo: tag(ret, "xMotivo") };
}

// ---------- distribuição ----------
/* nota que chega depois de já lançada no sistema (ex.: NF informada na pendência da compra): liga ao lançamento com o mesmo número e o mesmo fornecedor e marca como Lançada */
const nmN = (x: any) => String(x || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toUpperCase().replace(/[^A-Z0-9]+/g, " ").trim();
async function vinculaLancada(ch: string) {
  try {
    const { data: n } = await adm.from("notas_fiscais").select("id,numero,emitente_nome,emitente_doc,status,lancamento_id").eq("chave", ch).maybeSingle();
    if (!n || n.lancamento_id || !["Nova"].includes(n.status) || !n.numero) return;
    const { data: ls } = await adm.from("lancamentos_financeiros").select("id,pessoa,operacao,tipo").eq("documento", String(n.numero)).eq("tipo", "Pagar");
    const ok = (ls || []).filter((l: any) => nmN(l.pessoa) === nmN(n.emitente_nome)); if (!ok.length) return;
    await adm.from("notas_fiscais").update({ status: "Lançada", lancamento_id: ok[0].id, lancamentos_ids: ok.map((l: any) => l.id), tipo_interna: ok[0].operacao || null }).eq("id", n.id);
  } catch (_) { /* */ }
}
async function grava(e: any, xml: string, schema: string, nsu: string) {
  const fz = e.fazenda_id;
  if (/^resNFe/.test(schema)) {
    const ch = tag(xml, "chNFe"); if (!ch) return 0;
    const sit = tag(xml, "cSitNFe"); const { data: ja } = await adm.from("notas_fiscais").select("id").eq("fazenda_id", fz).eq("chave", ch).maybeSingle(); if (ja) return 0;
    await adm.from("notas_fiscais").insert({ fazenda_id: fz, chave: ch, numero: ch.slice(25, 34).replace(/^0+/, ""), serie: ch.slice(22, 25).replace(/^0+/, "") || "0", data_emissao: tag(xml, "dhEmi") || null,
      emitente_nome: tag(xml, "xNome"), emitente_doc: tag(xml, "CNPJ") || tag(xml, "CPF"), emitente_uf: null, destinatario_nome: e.nome, destinatario_doc: so(e.cpf_cnpj), valor_total: Number(tag(xml, "vNF")) || 0,
      situacao_sefaz: sit === "3" ? "Cancelada" : sit === "2" ? "Denegada" : "Autorizada", manifestacao: "Sem manifestação", status: sit === "3" ? "Cancelada" : sit === "2" ? "Denegada" : "Nova", completa: false,
      dados: { origem: "sefaz", nsu, schema } });
    await vinculaLancada(ch); return 1;
  }
  if (/^procNFe/.test(schema)) {
    const inf = tag(xml, "infNFe"); const ch = (xml.match(/Id="NFe(\d{44})"/) || [])[1]; if (!ch) return 0;
    const emit = tag(inf, "emit"), dest = tag(inf, "dest"), ide = tag(inf, "ide");
    const row: any = { fazenda_id: fz, chave: ch, numero: tag(ide, "nNF"), serie: tag(ide, "serie"), data_emissao: tag(ide, "dhEmi") || tag(ide, "dEmi") || null, natureza_operacao: tag(ide, "natOp"),
      emitente_nome: tag(emit, "xNome"), emitente_doc: tag(emit, "CNPJ") || tag(emit, "CPF"), emitente_uf: tag(tag(emit, "enderEmit"), "UF"), destinatario_nome: tag(dest, "xNome") || e.nome, destinatario_doc: so(e.cpf_cnpj),
      valor_total: Number(tag(tag(inf, "ICMSTot"), "vNF")) || 0, situacao_sefaz: "Autorizada", completa: true, xml };
    const { data: ja } = await adm.from("notas_fiscais").select("id,completa").eq("fazenda_id", fz).eq("chave", ch).maybeSingle();
    if (ja) { if (!ja.completa) await adm.from("notas_fiscais").update(row).eq("id", ja.id); return 0; }
    await adm.from("notas_fiscais").insert({ ...row, manifestacao: "Sem manifestação", status: "Nova", dados: { origem: "sefaz", nsu, schema } }); await vinculaLancada(ch); return 1;
  }
  if (/^(resEvento|procEventoNFe)/.test(schema)) {
    const ch = tag(xml, "chNFe"), tp = tag(xml, "tpEvento"); if (!ch) return 0;
    if (tp === "110111") await adm.from("notas_fiscais").update({ situacao_sefaz: "Cancelada", status: "Cancelada" }).eq("fazenda_id", fz).eq("chave", ch);
    if (tp === "210210") await adm.from("notas_fiscais").update({ manifestacao: "Ciência" }).eq("fazenda_id", fz).eq("chave", ch).eq("manifestacao", "Sem manifestação");
  }
  return 0;
}
async function consulta(e: any, C: any, corpo: string) {
  const doc = so(e.cpf_cnpj);
  const t = await soap(URL_DIST, "http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe/nfeDistDFeInteresse",
    `<nfeDistDFeInteresse xmlns="http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe"><nfeDadosMsg><distDFeInt xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.01"><tpAmb>1</tpAmb><cUFAutor>${UF_AUTOR}</cUFAutor>${docTag(doc)}${corpo}</distDFeInt></nfeDadosMsg></nfeDistDFeInteresse>`, C);
  const r = tag(t, "retDistDFeInt") || t; const docs: any[] = [];
  for (const m of r.matchAll(/<docZip NSU="(\d+)" schema="([^"]+)">([^<]+)<\/docZip>/g)) docs.push({ nsu: m[1], schema: m[2], xml: await gunzip(m[3]) });
  return { cStat: tag(r, "cStat"), motivo: tag(r, "xMotivo"), ult: tag(r, "ultNSU"), max: tag(r, "maxNSU"), docs };
}
// a nota é deste titular: pelo CPF/CNPJ ou, nas vindas do AgroHUB sem documento, pelo nome
const doDele = (e: any, p: any) => p.destinatario_doc ? so(p.destinatario_doc) === so(e.cpf_cnpj) : String(p.destinatario_nome || "").trim().toUpperCase() === String(e.nome || "").trim().toUpperCase();
// ciência da operação automática nas notas só com resumo (não usa a cota da distribuição, roda mesmo na espera de 1 h)
async function cienciaEmissor(e: any, C: any) {
      let cienc = 0, errC = ""; if (e.ciencia_auto) { const { data: ps0 } = await adm.from("notas_fiscais").select("id,chave,destinatario_doc,destinatario_nome").eq("fazenda_id", e.fazenda_id).eq("manifestacao", "Sem manifestação").eq("completa", false).neq("status", "Cancelada").gte("data_emissao", new Date(Date.now() - 10 * 86400e3).toISOString())  /* a SEFAZ só aceita a ciência até 10 dias da nota */.order("data_emissao", { ascending: false }).limit(200); const ps = (ps0 || []).filter(p => doDele(e, p)).slice(0, 20);
      for (const p of ps || []) { let r: any; try { r = await ciencia(p.chave, so(e.cpf_cnpj), C); } catch (x) { errC = "Ciência: " + String((x as Error).message || x).slice(0, 300); break; } if (!r.ok) errC = `Ciência: ${r.cStat} ${r.motivo}`; if (r.ok) { cienc++; await adm.from("notas_fiscais").update({ manifestacao: "Ciência", manifestacao_data: new Date().toISOString() }).eq("id", p.id); } } }
  return { cienc, errC };
}
async function capturaEmissor(e: any, forcar = false) {
  const { data: d0 } = await adm.from("nfe_dist").select("*").eq("emissor_id", e.id).maybeSingle();
  const D = d0 || { emissor_id: e.id, ult_nsu: "000000000000000" };
  if (!forcar && d0?.proxima && new Date(d0.proxima) > new Date()) { let ci: any = { cienc: 0, errC: "" }; try { ci = await cienciaEmissor(e, await certDo(e.id)); } catch (x) { ci.errC = String((x as Error).message || x); }
    if (ci.errC || ci.cienc) await adm.from("nfe_dist").update({ ultimo_erro: ci.errC || null }).eq("emissor_id", e.id);
    return { emissor: e.nome, pulou: "aguardando o intervalo da SEFAZ", proxima: d0.proxima, ciencia: ci.cienc, erroCiencia: ci.errC || undefined }; }
  const C = await certDo(e.id); let novas = 0, voltas = 0; const tipos: Record<string, number> = {}; let ult = D.ult_nsu || "000000000000000", st = "", mot = "", max = D.max_nsu || "", espera = 62; /* a SEFAZ exige 1 h cheia entre consultas (59 min 56 s já dá 656); o agendamento roda a cada 10 min e cada titular só consulta quando passou o intervalo */
  try {
    while (voltas++ < 20) {
      const R = await consulta(e, C, `<distNSU><ultNSU>${ult}</ultNSU></distNSU>`); st = R.cStat; mot = R.motivo;
      if (R.cStat === "138") { for (const x of R.docs) { const k = x.schema.split("_")[0]; tipos[k] = (tipos[k] || 0) + 1; novas += await grava(e, x.xml, x.schema, x.nsu); } ult = R.ult || ult; max = R.max || max; if (!R.max || ult >= R.max) break; continue; }
      if (R.cStat === "137") { ult = R.ult || ult; max = R.max || max; break; }
      if (R.max) max = R.max; espera = 62; break; /* 656 consumo indevido ou outro: NÃO avança o ultNSU (avançar pulava notas — ex.: Intergrãos 89036/89085/89129 da Kassandra) */ // 656 consumo indevido ou outro: espera 1 h
    }
    const { cienc, errC } = await cienciaEmissor(e, C);
    /* bloqueio da SEFAZ (656): guarda o histórico (últimos 50) para o aviso no sistema */
    let bloq: any = undefined; if (st === "656") { const ant = Array.isArray(d0?.bloqueios) ? d0.bloqueios : []; bloq = [{ em: new Date().toISOString(), motivo: mot, ult, desde: d0?.ultima_consulta || null }, ...ant].slice(0, 50); }
    await adm.from("nfe_dist").upsert({ emissor_id: e.id, ult_nsu: ult, max_nsu: max, proxima: new Date(Date.now() + espera * 60e3).toISOString(), ultima_consulta: new Date().toISOString(), ultimo_status: `${st} ${mot}`.trim(), ultimo_erro: errC || null, notas_novas: novas, ...(bloq ? { bloqueios: bloq } : {}) });
    return { emissor: e.nome, cStat: st, motivo: mot, novas, ciencia: cienc, erroCiencia: errC || undefined, ult, max, lidos: tipos };
  } catch (err) {
    await adm.from("nfe_dist").upsert({ emissor_id: e.id, ult_nsu: ult, max_nsu: max, proxima: new Date(Date.now() + 62 * 60e3).toISOString(), ultima_consulta: new Date().toISOString(), ultimo_erro: String((err as Error).message || err).slice(0, 500) });
    return { emissor: e.nome, erro: String((err as Error).message || err) };
  }
}
// ---------- situação da nota na SEFAZ (consulta protocolo, no autorizador da UF do emitente) ----------
const WS_SIT: Record<string, string> = {
  "13": "https://nfe.sefaz.am.gov.br/services2/services/NfeConsulta4",
  "29": "https://nfe.sefaz.ba.gov.br/webservices/NFeConsultaProtocolo4/NFeConsultaProtocolo4.asmx",
  "52": "https://nfe.sefaz.go.gov.br/nfe/services/NFeConsultaProtocolo4",
  "31": "https://nfe.fazenda.mg.gov.br/nfe2/services/NFeConsultaProtocolo4",
  "50": "https://nfe.sefaz.ms.gov.br/ws/NFeConsultaProtocolo4",
  "51": "https://nfe.sefaz.mt.gov.br/nfews/v2/services/NfeConsulta4",
  "26": "https://nfe.sefaz.pe.gov.br/nfe-service/services/NFeConsultaProtocolo4",
  "41": "https://nfe.sefa.pr.gov.br/nfe/NFeConsultaProtocolo4",
  "43": "https://nfe.sefazrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx",
  "35": "https://nfe.fazenda.sp.gov.br/ws/nfeconsultaprotocolo4.asmx",
  "21": "https://www.sefazvirtual.fazenda.gov.br/NFeConsultaProtocolo4/NFeConsultaProtocolo4.asmx",
};
const WS_SVRS = "https://nfe.svrs.rs.gov.br/ws/NfeConsulta/NfeConsulta4.asmx"; // demais UFs (inclui o Pará)
async function situacao(chave: string, C: any) {
  const url = WS_SIT[chave.slice(0, 2)] || WS_SVRS;
  const act = "http://www.portalfiscal.inf.br/nfe/wsdl/NFeConsultaProtocolo4/nfeConsultaNF";
  const corpo = `<nfeDadosMsg xmlns="http://www.portalfiscal.inf.br/nfe/wsdl/NFeConsultaProtocolo4"><consSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>1</tpAmb><xServ>CONSULTAR</xServ><chNFe>${chave}</chNFe></consSitNFe></nfeDadosMsg>`;
  // os servidores das SEFAZ estaduais usam a cadeia ICP-Brasil: conecta conferindo com ela (como no evento); se não der, tenta pelo banco
  let t = ""; try { t = await soapEvt(url, act, corpo, C); } catch (x1) { try { t = await soapCA(url, act, corpo, C); } catch (x2) { throw new Error(String((x1 as Error).message || x1).slice(0, 150) + " | " + String((x2 as Error).message || x2).slice(0, 150)); } }
  const r = tag(t, "retConsSitNFe") || t, cs = tag(r, "cStat"), mot = tag(r, "xMotivo");
  // cancelamento: cStat 101/151/155 ou evento 110111 homologado na lista de eventos da nota
  let canc: any = null; for (const m of r.matchAll(/<procEventoNFe[\s\S]*?<\/procEventoNFe>/g)) { const ev = m[0]; if (tag(ev, "tpEvento") === "110111" && ["135", "136", "155"].includes(tag(tag(ev, "retEvento"), "cStat"))) canc = { data: dataBR(tag(tag(ev, "infEvento"), "dhEvento")), just: tag(ev, "xJust") }; }
  const sit = canc || ["101", "151", "155"].includes(cs) ? "Cancelada" : ["110", "205", "301", "302", "303"].includes(cs) ? "Denegada" : ["100", "150"].includes(cs) ? "Autorizada" : "";
  return { sit, cStat: cs, motivo: mot, canc };
}

// confere a situação de uma lista de notas; pula a nota consultada há menos de `horas` (proteção contra consumo indevido),
// faz uma pausa entre consultas e para tudo se a SEFAZ acusar consumo indevido (656); nota cancelada que já estava lançada vira pendência
async function confereNotas(ids: string[], horas: number, pausa = 0) {
  const out: any[] = []; if (!ids.length) return out;
  const { data: es } = await adm.from("emissores_fiscais").select("*").eq("ativo", true).not("cert_enviado_em", "is", null);
  const certs: Record<string, any> = {}; let parar = "";
  for (let k = 0; k < ids.length; k += 100) {
    const { data: ns } = await adm.from("notas_fiscais").select("id,fazenda_id,chave,numero,emitente_nome,emitente_doc,valor_total,status,situacao_sefaz,destinatario_doc,destinatario_nome,dados,lancamento_id,lancamentos_ids").in("id", ids.slice(k, k + 100));
    for (const n of ns || []) {
      if (parar) { out.push({ id: n.id, erro: parar }); continue; }
      const ult = n.dados?.sit_em ? new Date(n.dados.sit_em).getTime() : 0;
      if (ult && Date.now() - ult < horas * 3600e3) { out.push({ id: n.id, sit: n.dados.sit || n.situacao_sefaz, pulou: true, quando: n.dados.sit_em }); continue; }
      const ch = so(n.chave); if (ch.length !== 44) { out.push({ id: n.id, erro: "sem chave" }); continue; }
      const e = (es || []).find((x: any) => x.fazenda_id === n.fazenda_id && doDele(x, n)) || (es || []).find((x: any) => x.fazenda_id === n.fazenda_id) || (es || [])[0];
      if (!e) { out.push({ id: n.id, erro: "nenhum certificado A1 enviado" }); continue; }
      try { const C = certs[e.id] || (certs[e.id] = await certDo(e.id)); const r = await situacao(ch, C);
        if (r.cStat === "656") { parar = "SEFAZ pediu para aguardar (consumo indevido); o restante fica para a próxima conferência"; out.push({ id: n.id, erro: parar }); continue; }
        const up: any = { dados: { ...(n.dados || {}), sit_em: new Date().toISOString(), sit: r.sit || null } };
        if (r.sit === "Cancelada" || r.sit === "Denegada") { up.situacao_sefaz = r.sit; up.status = r.sit; if (r.canc) { up.cancelamento_data = r.canc.data; up.cancelamento_just = r.canc.just || null; }
          if (n.status === "Lançada" || n.status === "Internalizada") {
            /* só diz "com lançamento" se existir de fato um lançamento ligado à nota (ou com o mesmo nº de documento) no sistema */
            const lids = [n.lancamento_id, ...(n.lancamentos_ids || [])].filter(Boolean); let lanc: any[] = [];
            if (lids.length) lanc = (await adm.from("lancamentos_financeiros").select("id,pessoa,documento,valor,vencimento,status").in("id", lids)).data || [];
            if (!lanc.length && n.numero) lanc = (await adm.from("lancamentos_financeiros").select("id,pessoa,documento,valor,vencimento,status").eq("documento", String(Number(n.numero) || n.numero)).limit(20)).data || [];
            if (lanc.length > 1 && n.emitente_nome) { const pn = String(n.emitente_nome).toUpperCase().slice(0, 10); const f = lanc.filter((l: any) => String(l.pessoa || "").toUpperCase().startsWith(pn)); if (f.length) lanc = f; }
            const vl = `R$ ${Number(n.valor_total || 0).toFixed(2).replace(".", ",")}`, sit = r.sit.toLowerCase();
            const pd: any = { fazenda_id: n.fazenda_id, tipo: "Geral", data: new Date(Date.now() - 3 * 3600e3).toISOString().slice(0, 10),
              titulo: lanc.length ? `NF ${n.numero} – ${n.emitente_nome} ${sit} na SEFAZ com lançamento no financeiro` : `NF ${n.numero} – ${n.emitente_nome} ${sit} na SEFAZ`,
              descricao: lanc.length ? `A nota (valor ${vl}) foi ${sit} pelo emitente e tem ${lanc.length === 1 ? "um lançamento" : lanc.length + " lançamentos"} no Financeiro (documento ${lanc[0].documento || "sem número"}). Confira e, se for o caso, exclua o lançamento.`
                : `A nota (valor ${vl}) foi ${sit} pelo emitente. Ela constava como lançada, mas não há lançamento ligado a ela no Financeiro do sistema. Confira com o fornecedor; se estiver tudo certo, marque como resolvida.` };
            let pe = await adm.from("pendencias").insert({ ...pd, dados: { nota_id: n.id, chave: ch, lancamentos: lanc.map((l: any) => l.id) } }).select("id"); if (pe.error) pe = await adm.from("pendencias").insert(pd).select("id");
            if (pe.error) console.error("pendência da NF " + n.numero + ": " + pe.error.message); } }
        else if (r.sit === "Autorizada" && n.situacao_sefaz !== "Autorizada") up.situacao_sefaz = "Autorizada";
        await adm.from("notas_fiscais").update(up).eq("id", n.id);
        out.push({ id: n.id, sit: r.sit, antes: n.status, cStat: r.cStat, motivo: r.motivo }); }
      catch (x) { out.push({ id: n.id, erro: String((x as Error).message || x).slice(0, 200) }); }
      if (pausa) await new Promise((ok) => setTimeout(ok, pausa));
    }
  }
  return out;
}

// notas com ciência e ainda sem XML: pede pela chave na rodada seguinte (manifestacao_data é só a data, sem hora)
async function completa(e: any) {
  const { data: ps0 } = await adm.from("notas_fiscais").select("id,chave,manifestacao_data,destinatario_doc,destinatario_nome").eq("fazenda_id", e.fazenda_id).eq("completa", false).eq("manifestacao", "Ciência").or(`manifestacao_data.is.null,manifestacao_data.lte.${new Date().toISOString().slice(0, 10)}`).neq("status", "Cancelada").gte("data_emissao", new Date(Date.now() - 85 * 86400e3).toISOString()) /* a SEFAZ só entrega pela chave até 90 dias (632 fora de prazo); repetir nota velha toda hora travava a captura com 656 */.order("data_emissao", { ascending: false }).limit(200);
  const ps = (ps0 || []).filter(p => doDele(e, p)).slice(0, 10);
  if (!ps.length) return 0; const C = await certDo(e.id); let n = 0; const det: string[] = [];
  for (const p of ps) { const R = await consulta(e, C, `<consChNFe><chNFe>${p.chave}</chNFe></consChNFe>`); let ok = false;
    for (const x of R.docs) if (/^procNFe/.test(x.schema)) { await grava(e, x.xml, x.schema, x.nsu); n++; ok = true; }
    if (!ok) det.push(`${String(p.chave).slice(25, 34)}: ${R.cStat} ${R.motivo}${R.docs.length ? " (" + R.docs.map((d: any) => d.schema).join(",") + ")" : ""}`); }
  // quando a SEFAZ não devolve o XML completo, guarda o motivo para aparecer nos certificados
  if (det.length) await adm.from("nfe_dist").update({ ultimo_erro: "XML completo ainda não liberado: " + det.join("; ").slice(0, 400) }).eq("emissor_id", e.id);
  return n;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: H });
  try {
    const body = await req.json().catch(() => ({}));
    const cron = req.headers.get("x-cron") === Deno.env.get("NFE_CRON_TOKEN");
    if (!cron) { // só usuário com acesso de administrador
      const tok = (req.headers.get("authorization") || "").replace(/^Bearer /i, "");
      const u = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: `Bearer ${tok}` } }, auth: { persistSession: false } });
      const { data: us } = await u.auth.getUser(tok); if (!us?.user) return resp({ erro: "Entre no sistema para continuar" }, 401);
      const { data: ok } = await u.rpc("eh_admin_acesso"); if (!ok) return resp({ erro: "Somente administrador pode mexer nos certificados" }, 403);
    }
    if (body.acao === "salvar") {
      const { data: e } = await adm.from("emissores_fiscais").select("*").eq("id", body.emissor_id).maybeSingle(); if (!e) return resp({ erro: "Emissor não encontrado" }, 400);
      let C; try { C = await abrePfx(body.pfx, body.senha || ""); } catch (x) { const m = String((x as Error).message || x); return resp({ erro: m === "senha" || /invalid|password|mac/i.test(m) ? "Senha do certificado incorreta" : m.startsWith("O arquivo") ? m : "Não foi possível abrir o certificado (" + m.slice(0, 120) + "): confira o arquivo .pfx/.p12 e a senha" }, 400); }
      const docE = so(e.cpf_cnpj); if (C.doc && docE && C.doc !== docE) return resp({ erro: `Este certificado é de ${C.cn} (documento ${C.doc}), não do emissor ${e.nome} (${e.cpf_cnpj})` }, 400);
      if (C.validade < new Date().toISOString().slice(0, 10)) return resp({ erro: `Este certificado venceu em ${C.validade.split("-").reverse().join("/")}` }, 400);
      const { enc, iv } = await cifra(JSON.stringify({ pfx: body.pfx, senha: body.senha || "" }));
      const g1 = await adm.from("certificados_a1").upsert({ emissor_id: e.id, titular: C.cn, doc: C.doc, validade: C.validade, enc, iv, atualizado_em: new Date().toISOString() }).select("emissor_id");
      if (g1.error || !g1.data?.length) return resp({ erro: "O certificado foi lido, mas não foi possível guardar: " + (g1.error?.message || "sem permissão no servidor") }, 500);
      const g2 = await adm.from("emissores_fiscais").update({ certificado_validade: C.validade, cert_titular: C.cn, cert_enviado_em: new Date().toISOString() }).eq("id", e.id).select("id");
      if (g2.error || !g2.data?.length) return resp({ erro: "O certificado foi guardado, mas o cadastro do emissor não foi atualizado: " + (g2.error?.message || "sem permissão") }, 500);
      return resp({ ok: true, titular: C.cn, validade: C.validade });
    }
    if (body.acao === "diag") { const k = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || ""; const a = await adm.from("certificados_a1").select("emissor_id", { count: "exact", head: true }); const b = await adm.from("emissores_fiscais").select("id", { count: "exact", head: true });
      return resp({ temChave: !!k, tipo: k.startsWith("sb_secret") ? "novo" : k.startsWith("ey") ? "jwt" : "outro", certs: a.count, erroCerts: a.error?.message, emiss: b.count, erroEm: b.error?.message }); }
    if (body.acao === "remover") { await adm.from("certificados_a1").delete().eq("emissor_id", body.emissor_id); await adm.from("emissores_fiscais").update({ cert_enviado_em: null, captura_ativa: false, ciencia_auto: false }).eq("id", body.emissor_id); return resp({ ok: true }); }
    if (body.acao === "capturar") {
      let q = adm.from("emissores_fiscais").select("*").eq("ativo", true).not("cert_enviado_em", "is", null);
      if (body.emissor_id) q = q.eq("id", body.emissor_id); else q = q.eq("captura_ativa", true);
      const { data: es } = await q; const out = [];
      for (const e of es || []) { const r: any = await capturaEmissor(e, false); if (!r.pulou && /^13[78]$/.test(String(r.cStat || ""))) { try { r.completadas = await completa(e); } catch (_) { /* */ } } out.push(r); } /* pedido pela chave só na hora em que a distribuição respondeu normal (não na espera nem depois de 656) */
      return resp({ ok: true, resultado: out });
    }
    if (body.acao === "chave") { // busca uma nota pela chave de acesso, tentando o certificado de cada titular
      const ch = so(body.chave); if (ch.length !== 44) return resp({ erro: "A chave precisa ter 44 números" }, 400);
      let q = adm.from("emissores_fiscais").select("*").eq("ativo", true).not("cert_enviado_em", "is", null);
      const { data: es } = await q; const tent: string[] = [];
      for (const e of es || []) {
        let R: any; try { R = await consulta(e, await certDo(e.id), `<consChNFe><chNFe>${ch}</chNFe></consChNFe>`); } catch (x) { tent.push(`${e.nome}: ${String((x as Error).message || x).slice(0, 150)}`); continue; }
        const nf = R.docs.filter((d: any) => /^(procNFe|resNFe)/.test(d.schema)); if (!nf.length) { tent.push(`${e.nome}: ${R.cStat} ${R.motivo}`); continue; }
        for (const d of R.docs) await grava(e, d.xml, d.schema, d.nsu);
        const { data: n } = await adm.from("notas_fiscais").select("id,numero,emitente_nome,completa,manifestacao").eq("fazenda_id", e.fazenda_id).eq("chave", ch).maybeSingle();
        if (n && !n.completa && e.ciencia_auto && n.manifestacao === "Sem manifestação") { try { const r = await ciencia(ch, so(e.cpf_cnpj), await certDo(e.id)); if (r.ok) await adm.from("notas_fiscais").update({ manifestacao: "Ciência", manifestacao_data: new Date().toISOString() }).eq("id", n.id); } catch (_) { /* */ } }
        // logo depois da ciência a SEFAZ costuma liberar o XML completo: tenta buscar na hora (2 vezes, com intervalo), sem esperar a próxima captura
        let completa = !!n?.completa;
        if (n && !completa) for (let t = 0; t < 2 && !completa; t++) { await new Promise(r => setTimeout(r, 4000));
          try { const R2 = await consulta(e, await certDo(e.id), `<consChNFe><chNFe>${ch}</chNFe></consChNFe>`); for (const d of R2.docs) if (/^procNFe/.test(d.schema)) { await grava(e, d.xml, d.schema, d.nsu); completa = true; } } catch (_) { break; } }
        return resp({ ok: true, achou: true, titular: e.nome, numero: n?.numero, emitente: n?.emitente_nome, completa });
      }
      return resp({ ok: true, achou: false, tentativas: tent });
    }
    if (body.acao === "situacao") { // 🔍 de uma nota (ou poucas): no máximo uma consulta por nota a cada 12 h
      return resp({ ok: true, resultado: await confereNotas((body.ids || []).slice(0, 5), 12) });
    }
    if (body.acao === "conferir") { // agendado (dias 1 e 15) ou rodado pelo administrador: notas dos últimos N dias ainda não canceladas
      const dias = Math.min(Number(body.dias) || 31, 60), de = new Date(Date.now() - dias * 864e5).toISOString().slice(0, 10);
      // cada chamada confere até 60 notas ainda não conferidas nas últimas 12 h (o agendamento chama de hora em hora nesses dias até terminar)
      const { data: ns } = await adm.from("notas_fiscais").select("id,dados").gte("data_emissao", de).not("status", "in", '("Cancelada","Denegada")').not("chave", "is", null).limit(3000);
      const lim = Date.now() - 12 * 3600e3, faltam = (ns || []).filter((x: any) => !x.dados?.sit_em || new Date(x.dados.sit_em).getTime() < lim);
      const res = await confereNotas(faltam.slice(0, 60).map((x: any) => x.id), 12, 400);
      return resp({ ok: true, conferidas: res.length, restantes: Math.max(0, faltam.length - 60), resultado: res });
    }
    return resp({ erro: "ação desconhecida" }, 400);
  } catch (err) { return resp({ erro: String((err as Error).message || err) }, 500); }
});
