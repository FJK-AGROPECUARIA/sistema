// FJK Sistema – funciona sem internet
// - o próprio app (página, ícones, bibliotecas) fica guardado no aparelho
// - toda consulta de dados (GET no banco) guarda a última resposta; sem sinal, usa a guardada
const VERSAO_SW = 'fjk-sw-5'; // v4: internet lenta abre com a cópia guardada (antes ficava a tela em branco esperando) // v3: a página fica guardada numa cópia só (antes cada conferência de versão guardava uma cópia nova)
const DADOS = 'fjk-sw-1-dados'; // cache dos dados do banco: mantido entre versões
const APP = ['./', './index.html', './manifest.json', './fjk-192.png', './fjk-512.png', './apple-touch-icon.png',
  'https://unpkg.com/leaflet@1.9.4/dist/leaflet.css', 'https://unpkg.com/leaflet@1.9.4/dist/leaflet.js', 'https://unpkg.com/leaflet-rotate@0.2.8/dist/leaflet-rotate-src.js',
  'https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(VERSAO_SW + '-app').then(c => Promise.all(APP.map(u => c.add(new Request(u, {cache:'reload'})).catch(() => {})))).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k.startsWith('fjk-sw-') && !k.startsWith(VERSAO_SW) && k !== DADOS) /* só as cópias antigas deste app: não apaga as de outros apps nem a do Localizar sem internet */.map(k => caches.delete(k)))).then(() => self.clients.claim()));
});

// rede primeiro; se a internet estiver ruim (resposta inteira não chega no tempo) ou sem sinal, devolve a última cópia guardada
// a busca na rede continua por trás e, quando termina, atualiza a cópia guardada (a próxima abertura já vem nova)
async function redePrimeiro(req, cacheNome, tempo, chave){
  const cache = await caches.open(cacheNome), k = chave || req;
  const rede = fetch(req).then(async r => { if (!r || !r.ok) return r; const corpo = await r.clone().arrayBuffer(); /* espera o corpo inteiro */
    const resp = new Response(corpo, {status:r.status, statusText:r.statusText, headers:r.headers}); cache.put(k, resp.clone()).catch(() => {}); return resp; });
  rede.catch(() => {}); /* se a resposta guardada já foi usada, um erro da rede por trás não atrapalha */
  if (!tempo) { try { return await rede; } catch(err) { const c = await cache.match(k, {ignoreVary:true}); if (c) return c; throw err; } }
  const espera = new Promise(res => setTimeout(() => res('tempo'), tempo));
  try {
    const r = await Promise.race([rede, espera]);
    if (r !== 'tempo') return r;
    const c = await cache.match(k, {ignoreVary:true}); if (c) return c; /* internet lenta: abre com a cópia guardada */
    return await rede; /* nada guardado ainda: espera a rede */
  } catch(err) {
    const c = await cache.match(k, {ignoreVary:true, ignoreSearch:false});
    if (c) return c;
    throw err;
  }
}
// guardado primeiro (bibliotecas de fora): usa a cópia e atualiza por trás
async function guardadoPrimeiro(req, cacheNome){
  const cache = await caches.open(cacheNome), c = await cache.match(req, {ignoreVary:true});
  const rede = fetch(req).then(r => { if (r && (r.ok || r.type === 'opaque')) cache.put(req, r.clone()).catch(() => {}); return r; }).catch(() => null);
  return c || (await rede) || Response.error();
}

self.addEventListener('fetch', e => {
  const req = e.request, u = new URL(req.url);
  if (req.method !== 'GET') return; // gravações vão direto (sem sinal, o app guarda na fila dele)
  // página do app
  if (req.mode === 'navigate' || (u.origin === location.origin && /\/(index\.html)?$/.test(u.pathname))) {
    // pede sempre a versão mais nova da página (sem cópia velha do navegador), para o app já abrir atualizado e não precisar recarregar depois
    const nova = new Request(req.url, {cache:'no-cache', credentials:'same-origin'});
    /* rede=1 (botão de atualizar): espera a página nova chegar inteira, sem limite de tempo, e guarda; a recarga seguinte já abre na versão nova */
    e.respondWith(redePrimeiro(nova, VERSAO_SW + '-app', u.searchParams.has('rede') ? 0 : 4000, new URL('./index.html', location.href).href).catch(() => caches.match('./index.html', {ignoreSearch:true})));
    return;
  }
  // arquivos do próprio app
  if (u.origin === location.origin) { e.respondWith(redePrimeiro(req, VERSAO_SW + '-app', 6000)); return; }
  // banco de dados (consultas e usuário)
  if (/supabase\.co$/.test(u.hostname) && (u.pathname.startsWith('/rest/v1/') || u.pathname === '/auth/v1/user')) {
    e.respondWith(redePrimeiro(req, DADOS, 8000)); return;
  }
  // bibliotecas (supabase, leaflet)
  if (/unpkg\.com|jsdelivr\.net/.test(u.hostname)) { e.respondWith(guardadoPrimeiro(req, VERSAO_SW + '-app')); return; }
});
