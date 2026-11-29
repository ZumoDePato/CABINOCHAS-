// Cabinochas · servidor puente entre la app y Codex / Aulario (Cloudflare Worker)
// La contraseña nunca se guarda en claro: viaja cifrada dentro del "token" que guarda el móvil,
// y solo este servidor (con SECRET) puede descifrarlo para volver a entrar cuando caduca la sesión.

const CODEX = 'https://www.codex.pro';
const AULA = 'https://www.informaticacentros.com/centrosnet/codexpro_agenda_aulas_listado.php';
const PREFIJO = 'CsmMadrid'; // alterUserCsmMadrid() en codex.pro
const UA = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1';
const REGLAS = { maxMin: 120, inicio: 9 * 60, fin: 21 * 60, antelacion: 7 };

class HttpErr extends Error { constructor(status, msg) { super(msg); this.status = status; } }

// ---------- HTTP con cookies ----------
class Jar {
  constructor(c = {}) { this.c = c; this.log = []; }
  set(url, res) {
    const host = new URL(url).hostname;
    const list = res.headers.getSetCookie ? res.headers.getSetCookie() : (res.headers.getAll ? res.headers.getAll('Set-Cookie') : []);
    for (const h of list) {
      const kv = h.split(';')[0]; const i = kv.indexOf('=');
      if (i < 1) continue;
      (this.c[host] ??= {})[kv.slice(0, i).trim()] = kv.slice(i + 1).trim();
    }
  }
  header(url) { return Object.entries(this.c[new URL(url).hostname] || {}).map(([k, v]) => k + '=' + v).join('; '); }
}

async function go(jar, url, { method = 'GET', form, extra } = {}) {
  for (let i = 0; i < 10; i++) {
    const headers = { 'User-Agent': UA, 'Accept-Language': 'es-ES,es;q=0.9' };
    const ck = jar.header(url); if (ck) headers.Cookie = ck;
    if (extra && i === 0) Object.assign(headers, extra);
    let body;
    if (form) { body = new URLSearchParams(form).toString(); headers['Content-Type'] = 'application/x-www-form-urlencoded'; }
    let res; try { res = await fetch(url, { method, headers, body, redirect: 'manual', signal: AbortSignal.timeout(12000) }); } catch (e) { throw new HttpErr(504, 'No hay respuesta de ' + new URL(url).hostname + ' (' + (e.name || 'error') + ': ' + (e.message || '') + ')'); }
    jar.set(url, res);
    jar.log.push(method[0] + ' ' + new URL(url).pathname.split('/').pop() + ' ' + res.status + ' c:' + (jar.header(url).match(/(^|; )[^=]+/g) || []).map(x => x.replace(/^; /, '')).join(',') + ' sc:' + (res.headers.getSetCookie ? res.headers.getSetCookie() : []).map(h => h.split('=')[0] + (/path=([^;]+)/i.exec(h)?.[1] || '')).join(','));
    const loc = res.headers.get('Location');
    if (res.status >= 300 && res.status < 400 && loc) { url = new URL(loc, url).href; method = 'GET'; form = undefined; continue; }
    const buf = await res.arrayBuffer();
    const cs = /charset=([\w-]+)/i.exec(res.headers.get('Content-Type') || '')?.[1] || 'utf-8';
    let text; try { text = new TextDecoder(cs).decode(buf); } catch { text = new TextDecoder().decode(buf); }
    return { url, status: res.status, text };
  }
  throw new HttpErr(502, 'Demasiadas redirecciones');
}

// ---------- utilidades HTML ----------
const ent = s => s.replace(/&#(\d+);/g, (_, n) => String.fromCharCode(+n)).replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&nbsp;/g, ' ')
  .replace(/&([aeiouAEIOU])(acute|grave|uml);/g, (_, v, k) => (v + { acute: '\u0301', grave: '\u0300', uml: '\u0308' }[k]).normalize('NFC')).replace(/&(n|N)tilde;/g, (_, v) => v === 'n' ? 'ñ' : 'Ñ');
function attr(tag, a) {
  const m = new RegExp('\\s' + a + '\\s*=\\s*(?:"([^"]*)"|\'([^\']*)\'|([^\\s>]+))', 'i').exec(tag);
  return m ? ent(m[1] ?? m[2] ?? m[3]) : null;
}
function campos(fragment) {
  const out = [];
  for (const t of fragment.matchAll(/<input\b[^>]*>/gi)) {
    const name = attr(t[0], 'name'); const type = (attr(t[0], 'type') || 'text').toLowerCase();
    if (!name || ['submit', 'button', 'checkbox', 'radio', 'file'].includes(type)) continue;
    out.push([name, attr(t[0], 'value') || '']);
  }
  for (const t of fragment.matchAll(/<textarea\b([^>]*)>([\s\S]*?)<\/textarea>/gi)) { const n = attr('<x ' + t[1] + '>', 'name'); if (n) out.push([n, ent(t[2])]); }
  return out;
}
function formulario(html, re) { const m = re.exec(html); return m ? campos(m[1]) : null; }
const b64 = s => { try { return new TextDecoder().decode(Uint8Array.from(atob(s), c => c.charCodeAt(0))); } catch { return ''; } };
const sinTildes = s => s.normalize('NFD').replace(/[\u0300-\u036f]/g, '');
const hhmm = m => String(Math.floor(m / 60)).padStart(2, '0') + ':' + String(m % 60).padStart(2, '0');
const aMin = s => { s = String(s).padStart(4, '0'); return +s.slice(0, 2) * 60 + +s.slice(2); };

// ---------- cifrado del token ----------
async function clave(env) {
  if (!env.SECRET) throw new HttpErr(500, 'Falta configurar SECRET en el servidor');
  const h = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(env.SECRET));
  return crypto.subtle.importKey('raw', h, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
async function cifrar(env, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await clave(env), new TextEncoder().encode(JSON.stringify(obj))));
  const all = new Uint8Array(12 + ct.length); all.set(iv); all.set(ct, 12);
  return btoa(String.fromCharCode(...all)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function descifrar(env, tok) {
  try {
    const bin = Uint8Array.from(atob(tok.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bin.slice(0, 12) }, await clave(env), bin.slice(12));
    return JSON.parse(new TextDecoder().decode(pt));
  } catch { throw new HttpErr(401, 'Sesión no válida, vuelve a entrar'); }
}

// ---------- Codex ----------
async function entrar(user, pass) {
  const jar = new Jar();
  await go(jar, CODEX + '/codexpro/csmmadrid.do');
  (jar.c['www.codex.pro'] ??= {}).loginUrlDial = '/codexpro/csmmadrid.do';
  let r = await go(jar, CODEX + '/codexpro/j_security_check', { method: 'POST', form: [['j_username', user], ['j_password', PREFIJO + pass]] });
  let html = r.text, pagina = r.url;
  if (!/logout\.do/.test(html)) { r = await go(jar, CODEX + '/codexpro/common/context.do'); html = r.text; pagina = r.url; }
  if (!/logout\.do/.test(html)) throw new HttpErr(401, 'Usuario o contraseña incorrectos');
  if (/ExceptionPage/i.test(pagina)) { r = await go(jar, CODEX + '/codexpro/common/context.do'); html = r.text; pagina = r.url; }
  if (/ExceptionPage|j_security_check|loginError/i.test(pagina)) {
    const txt = ent(html.replace(/<(script|style)[\s\S]*?<\/\1>/gi, ' ').replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim(); const i = txt.indexOf('[codex] Error'); const msg = (i >= 0 ? txt.slice(i) : txt).slice(0, 450);
    throw new HttpErr(401, 'Codex responde con error (' + pagina.split('/').pop() + '): ' + msg + ' · v7 · ' + jar.log.join(' | '));
  }
  let accionUrl = AULA, paginaForm = pagina;
  const buscar = h => { const m = /<form[^>]*codexpro_agenda_aulas_listado\.php[^>]*>([\s\S]*?)<\/form>/i.exec(h); if (!m) return null; const ac = attr(m[0].slice(0, m[0].indexOf('>') + 1), 'action'); if (ac) { try { accionUrl = new URL(ac, paginaForm).href; } catch {} } return campos(m[1]); };
  const planes = h => [...h.matchAll(/(?:href|action)\s*=\s*["']([^"']*welcome\.do\?[^"']*(?:centreId|studyPlanId)[^"']*)["']/gi)].map(m => new URL(ent(m[1]), CODEX + '/codexpro/common/').href);
  let acceso = buscar(html);
  const vistos = [pagina];
  if (!acceso) {
    let paginas = [html];
    if (!planes(html).length) { const c = await go(jar, CODEX + '/codexpro/common/context.do'); paginas.push(c.text); vistos.push(c.url); }
    for (const h of paginas) for (const u of planes(h)) {
      const w = await go(jar, u); vistos.push(w.url); paginaForm = w.url; acceso = buscar(w.text); if (acceso) break;
      html = w.text;
    }
  }
  if (!acceso) {
    const acciones = [...html.matchAll(/<form[^>]*action\s*=\s*["']([^"']*)["']/gi)].map(m => m[1]).slice(0, 5).join(' | ');
    const enlaces = [...html.matchAll(/href\s*=\s*["']([^"']*(?:welcome|aula|context)[^"']*)["']/gi)].map(m => m[1]).slice(0, 5).join(' | ');
    throw new HttpErr(502, 'No encuentro el acceso al Aulario. Páginas: ' + vistos.join(' > ') + ' · formularios: ' + (acciones || 'ninguno') + ' · enlaces: ' + (enlaces || 'ninguno'));
  }
  const a = await go(jar, accionUrl, { method: 'POST', form: acceso, extra: { Referer: paginaForm, Origin: new URL(paginaForm).origin } });
  if (!/formu_reservar/.test(a.text)) {
    const t = ent(a.text.replace(/<(script|style)[\s\S]*?<\/\1>/gi, ' ').replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim().slice(0, 300);
    throw new HttpErr(502, 'El Aulario no ha respondido como esperaba · v9 · acción ' + accionUrl + ' · ' + a.status + ' ' + a.url + ' · campos: ' + acceso.map(f => f[0] + '=' + String(f[1]).length).join(',') + ' · ' + t);
  }
  const uid = b64((acceso.find(f => f[0] === 'user_id') || [])[1] || '');
  return { jar, html: a.text, uid };
}

// Abre una sesión: reutiliza las cookies del token y, si han caducado, vuelve a entrar.
async function sesion(env, token) {
  const t = await descifrar(env, token);
  let jar = new Jar(t.c || {}), nuevo = null;
  const ok = async () => /formu_reservar/.test((await go(jar, AULA)).text);
  if (!t.c || !(await ok())) {
    const s = await entrar(t.u, t.p);
    jar = s.jar; t.c = jar.c; t.uid = s.uid;
    nuevo = await cifrar(env, t);
  }
  return { jar, t, nuevo };
}

const fechaCodex = iso => { const [y, m, d] = iso.split('-'); return `${d}-${m}-${y}`; };
async function listado(jar, iso) {
  const form = [['fecha', fechaCodex(iso)], ['filtro_Codigo_Aula[]', ''], ['filtro_hora_inicio', '9'], ['filtro_hora_fin', '21'], ['filtro_intervalo', '30'], ['filtro_Codigo_AulaServicios[]', ''], ['filtro_BloqueadoReserva[]', ''], ['filtro_vista', ''], ['td_height', '28']];
  const r = await go(jar, AULA, { method: 'POST', form });
  if (!/formu_reservar/.test(r.text)) throw new HttpErr(440, 'Sesión caducada');
  return r.text;
}

function analizar(html) {
  const aulas = [];
  const sel = /name=["']?filtro_Codigo_Aula\[\]["']?[^>]*>([\s\S]*?)<\/select>/i.exec(html);
  if (sel) for (const o of sel[1].matchAll(/<option\b([^>]*)>([^<]*)/gi)) { const v = attr('<x ' + o[1] + '>', 'value'); if (v) aulas.push({ c: v, n: ent(o[2]).trim() }); }
  const reservables = new Set([...html.matchAll(/reservar\('(\d+)'/g)].map(m => m[1]));
  let ocup = {};
  const mm = /var\s+matriz_disponibilidades\s*=\s*(\{[\s\S]*?\});/.exec(html);
  if (mm) { try { ocup = JSON.parse(mm[1]); } catch {} }
  const ocupado = {};
  for (const [c, iv] of Object.entries(ocup)) ocupado[c] = Object.entries(iv).map(([a, b]) => [aMin(a), aMin(b)]).filter(([a, b]) => b > a);
  const alumno = /reservar_Alumno\.value\s*=\s*["']([^"']*)["']/.exec(html)?.[1] || '';
  const nombre = /reservar_Alumno_Nombre\.value\s*=\s*["']([^"']*)["']/.exec(html)?.[1] || /name=["']?reservar_Alumno_Nombre["']?[^>]*value=["']([^"']+)["']/i.exec(html)?.[1] || '';
  const textos = [...html.matchAll(/atob\('([A-Za-z0-9+/=]+)'\)/g)].map(m => b64(m[1]));
  return { aulas: aulas.filter(a => /^(-?1C|CS|2C)\d/i.test(a.n) || (reservables.size ? reservables.has(a.c) : true)), ocupado, alumno, nombre: ent(nombre), textos };
}

function misReservas(info, iso) {
  if (!info.nombre) return [];
  const n = sinTildes(info.nombre).toLowerCase(), out = [], vistos = new Set();
  for (const t of info.textos) {
    if (!sinTildes(t).toLowerCase().includes(n)) continue;
    const h = /(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})/.exec(t), a = /Aula:\s*(\d+)\s*-\s*([^\n]+)/.exec(t);
    if (!h || !a) continue;
    const k = a[1] + h[0]; if (vistos.has(k)) continue; vistos.add(k);
    out.push({ dia: iso, c: a[1], n: a[2].trim(), ini: hhmm(+h[1] * 60 + +h[2]), fin: hhmm(+h[3] * 60 + +h[4]) });
  }
  return out;
}

const libre = (info, c, a, b) => !(info.ocupado[c] || []).some(([x, y]) => x < b && y > a);

function hoyMadrid(sum = 0) {
  const d = new Date(Date.now() + sum * 864e5);
  return new Intl.DateTimeFormat('en-CA', { timeZone: 'Europe/Madrid' }).format(d);
}

async function reservar(env, s, { dia, c, ini, fin, desc }) {
  const a = aMin(ini.replace(':', '')), b = aMin(fin.replace(':', ''));
  if (b - a > REGLAS.maxMin || b <= a) throw new HttpErr(400, 'Máximo 2 horas por reserva');
  if (a < REGLAS.inicio || b > REGLAS.fin) throw new HttpErr(400, 'El horario de reserva es de 9:00 a 21:00');
  if (dia < hoyMadrid() || dia > hoyMadrid(REGLAS.antelacion)) throw new HttpErr(400, 'Solo se puede reservar hasta 7 días antes');
  const html = await listado(s.jar, dia);
  const info = analizar(html);
  const aula = info.aulas.find(x => x.c === c);
  if (!aula) throw new HttpErr(403, 'No puedes reservar esa aula');
  if (!libre(info, c, a, b)) throw new HttpErr(409, 'Esa franja ya está ocupada');
  const base = formulario(html, /<form[^>]*name=["']?formu_reservar["']?[^>]*>([\s\S]*?)<\/form>/i) || [];
  const set = { reservar_reserva_manual: 'SI', reservar_mod_reserva_manual: '', reservar_mod_ID_Aulas_Reservas: '', reservar_Aula: aula.n, reservar_Codigo_Aula: c, reservar_fecha: fechaCodex(dia), reservar_Hora_Inicio: hhmm(a), reservar_Hora_Fin: hhmm(b), reservar_ReservaDetalle: sinTildes(desc || 'Estudio').slice(0, 60), reservar_Alumno: info.alumno || s.t.uid || '', reservar_Alumno_Nombre: info.nombre || '', miscrollX: '0', miscrollY: '0' };
  const form = base.filter(([k]) => !(k in set)).concat(Object.entries(set));
  const r = await go(s.jar, AULA, { method: 'POST', form });
  const despues = analizar(r.text);
  if (libre(despues, c, a, b)) {
    const aviso = /alert\(\s*["']([^"']{5,200})["']\s*\)/.exec(r.text.slice(0, 4000))?.[1];
    throw new HttpErr(422, aviso ? 'Codex dice: ' + aviso : 'Codex no ha guardado la reserva');
  }
  return { ok: true, dia, c, n: aula.n, ini: hhmm(a), fin: hhmm(b) };
}

// ---------- API ----------
const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type' };
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS } });

async function api(path, body, env) {
  if (path === '/login') {
    const { user, pass } = body;
    if (!user || !pass) throw new HttpErr(400, 'Falta usuario o contraseña');
    const s = await entrar(String(user).trim(), String(pass));
    const info = analizar(s.html);
    const token = await cifrar(env, { u: String(user).trim(), p: String(pass), c: s.jar.c, uid: s.uid });
    return { token, nombre: info.nombre || user };
  }
  const s = await sesion(env, body.token || '');
  const res = await (async () => {
    if (path === '/dia') {
      const info = analizar(await listado(s.jar, body.dia));
      return { aulas: info.aulas, ocupado: info.ocupado, mias: misReservas(info, body.dia) };
    }
    if (path === '/mias') {
      const out = [];
      for (let i = 0; i <= REGLAS.antelacion; i++) { const d = hoyMadrid(i); out.push(...misReservas(analizar(await listado(s.jar, d)), d)); }
      return { mias: out };
    }
    if (path === '/reservar') return reservar(env, s, body);
    if (path === '/auto') {
      if (!env.KV) throw new HttpErr(501, 'La reserva automática necesita el almacén KV');
      await env.KV.put('auto:' + s.t.u, JSON.stringify({ token: body.token, reglas: body.reglas || [] }));
      return { ok: true };
    }
    throw new HttpErr(404, 'No existe');
  })();
  if (s.nuevo) res.token = s.nuevo;
  return res;
}

// Reserva automática: cada hora mira el día que acaba de entrar en plazo (hoy + 7).
async function automatico(env) {
  if (!env.KV) return;
  const dia = hoyMadrid(REGLAS.antelacion), dow = new Date(dia + 'T12:00Z').getUTCDay();
  const lista = await env.KV.list({ prefix: 'auto:' });
  for (const k of lista.keys) {
    const reg = JSON.parse(await env.KV.get(k.name) || '{}');
    for (const r of (reg.reglas || []).filter(r => r.on && r.wd === dow)) {
      const hecho = `hecho:${k.name}:${r.id}:${dia}`;
      if (await env.KV.get(hecho)) continue;
      try {
        const s = await sesion(env, reg.token);
        if (s.nuevo) { reg.token = s.nuevo; await env.KV.put(k.name, JSON.stringify(reg)); }
        for (const c of r.pref) {
          try { await reservar(env, s, { dia, c, ini: r.ini, fin: r.fin, desc: r.desc || 'Estudio' }); await env.KV.put(hecho, c, { expirationTtl: 864e3 }); break; }
          catch (e) { if (![409, 403].includes(e.status)) throw e; }
        }
      } catch (e) { console.log('auto', k.name, e.message); }
    }
  }
}

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    const path = new URL(req.url).pathname;
    if (req.method === 'GET' && path === '/') return json({ ok: true, app: 'Cabinochas' });
    if (req.method !== 'POST') return json({ error: 'Usa POST' }, 405);
    try { return json(await api(path, await req.json().catch(() => ({})), env)); }
    catch (e) { return json({ error: e.message || 'Error' }, e.status || 500); }
  },
  async scheduled(_ev, env, ctx) { ctx.waitUntil(automatico(env)); }
};
