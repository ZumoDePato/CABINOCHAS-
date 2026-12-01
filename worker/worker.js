// Cabinochas · servidor puente entre la app y Codex / Aulario (Cloudflare Worker)
// La contraseña nunca se guarda en claro: viaja cifrada dentro del "token" que guarda el móvil,
// y solo este servidor (con SECRET) puede descifrarlo para volver a entrar cuando caduca la sesión.

const CODEX = 'https://www.codex.pro';
const AULA = 'https://www.informaticacentros.com/centrosnet/codexpro_agenda_aulas_listado.php';
const PREFIJO = 'CsmMadrid'; // alterUserCsmMadrid() en codex.pro
const UA = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1';
const MAX_AUTO = 9;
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

async function go(jar, url, { method = 'GET', form, extra, reintentos = 0 } = {}) {
  for (let i = 0; i < 10; i++) {
    const headers = { 'User-Agent': UA, 'Accept-Language': 'es-ES,es;q=0.9' };
    const ck = jar.header(url); if (ck) headers.Cookie = ck;
    if (extra && i === 0) Object.assign(headers, extra);
    let body;
    if (form) { body = new URLSearchParams(form).toString(); headers['Content-Type'] = 'application/x-www-form-urlencoded'; }
    let res;
    for (let n = 0; ; n++) {
      try { res = await fetch(url, { method, headers, body, redirect: 'manual', signal: AbortSignal.timeout(i === 0 && n === 0 && reintentos ? 15000 : 20000) }); break; }
      catch (e) { if (n >= reintentos) throw new HttpErr(504, 'Codex tarda demasiado en responder (' + new URL(url).hostname + '). Inténtalo de nuevo en un momento.'); }
    }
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
  const s = { env, t, jar: new Jar(t.c || {}), nuevo: null, renovando: null };
  if (!t.c) await renovar(s);
  return s;
}
// Vuelve a iniciar sesión en Codex (una sola vez aunque varias peticiones lo pidan a la vez)
function renovar(s) {
  s.renovando ??= (async () => {
    const e = await entrar(s.t.u, s.t.p);
    s.jar = e.jar; s.t.c = e.jar.c; s.t.uid = e.uid;
    s.nuevo = await cifrar(s.env, s.t);
  })().finally(() => { s.renovando = null; });
  return s.renovando;
}

const fechaCodex = iso => { const [y, m, d] = iso.split('-'); return `${d}-${m}-${y}`; };
async function listado(jar, iso) {
  const form = [['fecha', fechaCodex(iso)], ['filtro_Codigo_Aula[]', ''], ['filtro_hora_inicio', '9'], ['filtro_hora_fin', '21'], ['filtro_intervalo', '30'], ['filtro_Codigo_AulaServicios[]', ''], ['filtro_BloqueadoReserva[]', ''], ['filtro_vista', ''], ['td_height', '28']];
  const r = await go(jar, AULA, { method: 'POST', form, reintentos: 1 });
  if (!/formu_reservar/.test(r.text)) throw new HttpErr(440, 'Sesión caducada');
  return r.text;
}

// Caché corta en memoria: si la app pide el mismo día varias veces seguidas, no se vuelve a esperar al Aulario
const CACHE = new Map(), CACHE_MS = 45000;
const claveCache = (s, iso) => (s.t.u || '') + '|' + iso;
function olvidar(s, iso) { CACHE.delete(claveCache(s, iso)); }
async function listadoS(s, iso, { fresco = false } = {}) {
  const k = claveCache(s, iso), c = CACHE.get(k);
  if (!fresco && c && Date.now() - c.t < CACHE_MS) return c.p;
  const p = (async () => {
    try { return await listado(s.jar, iso); }
    catch (e) { if (e.status !== 440) throw e; await renovar(s); return listado(s.jar, iso); }
  })();
  CACHE.set(k, { t: Date.now(), p });
  p.catch(() => CACHE.delete(k));
  if (CACHE.size > 300) for (const [kk, v] of CACHE) if (Date.now() - v.t > CACHE_MS) CACHE.delete(kk);
  return p;
}

// Valor propio del alumno que ha iniciado sesión (Codex lo rellena en el formulario de reserva)
function propio(html, campo) {
  for (const m of html.matchAll(new RegExp(campo + '\\.value\\s*=\\s*["\']([^"\']+)["\']', 'g'))) if (m[1].trim()) return m[1].trim();
  const f = new RegExp('name=["\']?' + campo + '["\']?[^>]*value=["\']([^"\']+)["\']', 'i').exec(html) || new RegExp('value=["\']([^"\']+)["\'][^>]*name=["\']?' + campo + '["\']?[\\s>/]', 'i').exec(html);
  return f ? f[1].trim() : '';
}

function analizar(html, { textos: conTextos = true } = {}) {
  const aulas = [];
  const sel = /name=["']?filtro_Codigo_Aula\[\]["']?[^>]*>([\s\S]*?)<\/select>/i.exec(html);
  if (sel) for (const o of sel[1].matchAll(/<option\b([^>]*)>([^<]*)/gi)) { const v = attr('<x ' + o[1] + '>', 'value'); if (v) aulas.push({ c: v, n: ent(o[2]).trim() }); }
  const reservables = new Set([...html.matchAll(/reservar\('(\d+)'/g)].map(m => m[1]));
  let ocup = {};
  const mm = /var\s+matriz_disponibilidades\s*=\s*(\{[\s\S]*?\});/.exec(html);
  if (mm) { try { ocup = JSON.parse(mm[1]); } catch {} }
  const ocupado = {};
  for (const [c, iv] of Object.entries(ocup)) ocupado[c] = Object.entries(iv).map(([a, b]) => [aMin(a), aMin(b)]).filter(([a, b]) => b > a);
  const alumno = propio(html, 'reservar_Alumno');
  const nombre = propio(html, 'reservar_Alumno_Nombre');
  const textos = conTextos ? [...html.matchAll(/atob\('([A-Za-z0-9+/=]+)'\)/g)].map(m => b64(m[1])).filter(t => t.includes('Alumno:')) : [];
  // Bloqueadas para este alumno: Codex pone el icono de prohibido y no deja pulsar sus casillas.
  const bloq = new Set();
  for (const m of html.matchAll(/<img\b[^>]*>/gi)) {
    if (!/prohib|bloque|forbid|no_?reserv|denegad|stop|block/i.test(m[0])) continue;
    const antes = html.slice(Math.max(0, m.index - 700), m.index);
    const cod = [...antes.matchAll(/(?:td|div|tr|th|aula|fila)[-_](\d{2,4})\b/gi)].pop()?.[1];
    if (cod) bloq.add(cod);
  }
  const libreAlgo = c => { let t = REGLAS.inicio; for (const [x, y] of [...(ocupado[c] || [])].sort((p, q) => p[0] - q[0])) { if (x - t >= 30) return true; t = Math.max(t, y); } return REGLAS.fin - t >= 30; };
  const lista = aulas.filter(a => /^(-?1C|CS|2C)\d/i.test(a.n) || (reservables.size ? reservables.has(a.c) : true))
    .map(a => (bloq.has(a.c) || (reservables.size && !reservables.has(a.c) && libreAlgo(a.c))) ? { ...a, bloq: true } : a);
  return { aulas: lista, ocupado, alumno, nombre: ent(nombre), textos };
}

const normNombre = x => sinTildes(String(x || '')).toLowerCase().replace(/\s+/g, ' ').trim();
const alumnoDe = t => { const m = /Alumno:\s*([^<\n]+?)\s*(?:<|Observaciones|$)/.exec(t); return m ? ent(m[1]).trim() : ''; };
// Tus reservas son SOLO las que están a tu nombre (el del alumno con el que has entrado en Codex).
// Si aún no se conoce tu nombre, solo cuentan las que Codex te deja borrar.
function misReservas(info, iso, nombre) {
  const out = [], vistos = new Set(), yo = normNombre(nombre);
  const datos = t => { const h = /(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})/.exec(t), a = /Aula:\s*(\d+)\s*-\s*([^<\n]+)/.exec(t); return h && a ? { dia: iso, c: a[1], n: ent(a[2]).trim(), ini: hhmm(+h[1] * 60 + +h[2]), fin: hhmm(+h[3] * 60 + +h[4]) } : null; };
  const ids = {};
  for (const t of info.textos) { const b = /borrar_reserva_manual\('([^']+)'\s*,\s*'([^']*)'\)/.exec(t), d = datos(t); if (b && d) ids[d.c + d.ini] = { id: b[1], det: b[2] }; }
  for (const t of info.textos) {
    const d = datos(t); if (!d || vistos.has(d.c + d.ini)) continue;
    const al = normNombre(alumnoDe(t)), b = ids[d.c + d.ini];
    const mia = yo ? al === yo : (!!b && /borrar_reserva_manual/.test(t));
    if (!mia) continue;
    vistos.add(d.c + d.ini);
    // Clase: lleva profesor, asignatura o grupo, o es de horario fijo (no es una reserva tuya de estudio)
    const prof = /Profesor(?:a)?\s*:\s*([^<\n]*?)\s*(?:<|Alumno|Reserva|Observaciones|$)/i.exec(t)?.[1]?.trim();
    const clase = !!prof || /Asignatura\s*:|Grupo\s*:|borrar_reserva_horario_grupo|borrar_reserva_periodica/i.test(t);
    const tipo = /Reserva\s*:\s*([^<\n]*?)\s*(?:<|Alumno|Profesor|Observaciones|$)/i.exec(t)?.[1]?.trim() || '';
    if (clase) { out.push({ ...d, id: null, det: '', clase: true, prof: prof ? ent(prof) : '', que: ent(tipo) }); continue; }
    out.push(b ? { ...d, id: b.id, det: b.det } : { ...d, id: null, det: '', enCurso: true });
  }
  return out;
}
const nombreForm = html => propio(html, 'reservar_Alumno_Nombre');
async function misDia(s, html, iso) {
  const n = nombreForm(html);
  if (n && n !== s.t.nom2) { s.t.nom2 = n; s.nuevo = await cifrar(s.env, s.t); }
  return misReservas(analizar(html), iso, s.t.nom2 || n);
}

const libre = (info, c, a, b) => !(info.ocupado[c] || []).some(([x, y]) => x < b && y > a);

function hoyMadrid(sum = 0) {
  const d = new Date(Date.now() + sum * 864e5);
  return new Intl.DateTimeFormat('en-CA', { timeZone: 'Europe/Madrid' }).format(d);
}


async function anular(env, s, { dia, id }) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(dia)) || !id) throw new HttpErr(400, 'Faltan datos');
  if (dia < hoyMadrid(0)) throw new HttpErr(400, 'No se pueden anular reservas de días pasados');
  const antes = await misDia(s, await listadoS(s, dia, { fresco: true }), dia);
  const res = antes.find(r => r.id === id);
  if (!res) throw new HttpErr(404, 'No encuentro esa reserva entre las tuyas (puede que ya esté anulada)');
  const form = [['fecha', fechaCodex(dia)], ['filtro_Codigo_Aula[]', ''], ['filtro_hora_inicio', '9'], ['filtro_hora_fin', '21'], ['filtro_intervalo', '30'], ['filtro_Codigo_AulaServicios[]', ''], ['filtro_BloqueadoReserva[]', ''], ['filtro_vista', ''], ['td_height', '28'],
    ['borrar_reserva_manual', 'SI'], ['borrar_reserva_periodica', ''], ['borrar_ID_Aulas_Reservas', id], ['borrar_reserva_horario_grupo', ''], ['borrar_Grupo', ''], ['borrar_Hora_Inicio', ''], ['borrar_Hora_Fin', ''], ['borrar_Aula', ''], ['miscrollX2', '0'], ['miscrollY2', '0']];
  const r = await go(s.jar, AULA, { method: 'POST', form });
  if (!/formu_reservar/.test(r.text)) throw new HttpErr(502, 'Codex no ha respondido al anular');
  const despues = await misDia(s, r.text, dia);
  olvidar(s, dia);
  if (despues.some(x => x.id === id)) throw new HttpErr(502, 'Codex no ha anulado la reserva');
  return { ok: true, anulada: { dia, c: res.c, n: res.n, ini: res.ini, fin: res.fin } };
}

async function reservar(env, s, { dia, c, ini, fin, desc }) {
  const a = aMin(ini.replace(':', '')), b = aMin(fin.replace(':', ''));
  if (b - a > REGLAS.maxMin || b <= a) throw new HttpErr(400, 'Máximo 2 horas por reserva');
  if (a < REGLAS.inicio || b > REGLAS.fin) throw new HttpErr(400, 'El horario de reserva es de 9:00 a 21:00');
  if (dia < hoyMadrid() || dia > hoyMadrid(REGLAS.antelacion)) throw new HttpErr(400, 'Solo se puede reservar hasta 7 días antes');
  const html = await listadoS(s, dia, { fresco: true });
  const info = analizar(html);
  const aula = info.aulas.find(x => x.c === c);
  if (!aula || aula.bloq) throw new HttpErr(403, (aula ? aula.n : 'Esa aula') + ' no se puede reservar con tu usuario (en Codex sale con el icono de prohibido)');
  if (!libre(info, c, a, b)) throw new HttpErr(409, 'Esa franja ya está ocupada');
  const base = formulario(html, /<form[^>]*name=["']?formu_reservar["']?[^>]*>([\s\S]*?)<\/form>/i) || [];
  const set = { reservar_reserva_manual: 'SI', reservar_mod_reserva_manual: '', reservar_mod_ID_Aulas_Reservas: '', reservar_Aula: aula.n, reservar_Codigo_Aula: c, reservar_fecha: fechaCodex(dia), reservar_Hora_Inicio: hhmm(a), reservar_Hora_Fin: hhmm(b), reservar_ReservaDetalle: sinTildes(desc || 'Estudio').slice(0, 60), reservar_Alumno: info.alumno || s.t.uid || '', reservar_Alumno_Nombre: info.nombre || '', miscrollX: '0', miscrollY: '0' };
  const form = base.filter(([k]) => !(k in set)).concat(Object.entries(set));
  const r = await go(s.jar, AULA, { method: 'POST', form });
  olvidar(s, dia);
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
    const token = await cifrar(env, { u: String(user).trim(), p: String(pass), c: s.jar.c, uid: s.uid });
    const nom = propio(s.html, 'reservar_Alumno_Nombre');
    return { token, nombre: nom ? ent(nom) : user };
  }
  const s = await sesion(env, body.token || '');
  const res = await (async () => {
    if (path === '/dia') {
      const html = await listadoS(s, body.dia), info = analizar(html);
      return { aulas: info.aulas, ocupado: info.ocupado, mias: await misDia(s, html, body.dia) };
    }
    if (path === '/mias') {
      const d = body.dia || hoyMadrid(0);
      return { mias: await misDia(s, await listadoS(s, d), d) };
    }
    if (path === '/reservar') return reservar(env, s, body);
    if (path === '/ia') return asistente(env, s, body);
    if (path === '/anular') return anular(env, s, body);
    if (path === '/auto') {
      const reglas = body.reglas || [];
      if (!env.KV) return { ok: true, activo: false };
      await env.KV.put('auto:' + s.t.u, JSON.stringify({ token: s.nuevo || body.token, reglas }));
      return { ok: true, activo: true };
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
    for (const r of (reg.reglas || []).slice(0, MAX_AUTO).filter(r => r.on && r.wd === dow)) {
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


// ---------- Asistente (IA gratuita de Cloudflare + datos reales del Aulario) ----------
const DIAS_ES = ['domingo', 'lunes', 'martes', 'miércoles', 'jueves', 'viernes', 'sábado'];
const MESES_ES = ['enero', 'febrero', 'marzo', 'abril', 'mayo', 'junio', 'julio', 'agosto', 'septiembre', 'octubre', 'noviembre', 'diciembre'];
const ahoraMin = () => { const p = new Intl.DateTimeFormat('en-GB', { timeZone: 'Europe/Madrid', hour: '2-digit', minute: '2-digit', hour12: false }).formatToParts(new Date()); return (+p.find(x => x.type === 'hour').value % 24) * 60 + +p.find(x => x.type === 'minute').value; };
const fechaLarga = iso => { const d = new Date(iso + 'T12:00Z'); return DIAS_ES[d.getUTCDay()] + ' ' + d.getUTCDate() + ' de ' + MESES_ES[d.getUTCMonth()]; };
const esCabina = n => /^(-?1C|CS|2C)\d/i.test(n);
const zonaDe = n => /^-1C/i.test(n) ? 'Sótano' : /^(1C|CS)/i.test(n) ? '1ª planta' : /^2C/i.test(n) ? '2ª planta' : 'Aulas';
const aMinutos = t => { const m = /^(\d{1,2}):(\d{2})$/.exec(String(t || '').trim()); return m ? +m[1] * 60 + +m[2] : null; };

function entenderSimple(txt, hoy) {
  const t = sinTildes(String(txt).toLowerCase()), r = {};
  const sumar = n => hoyMadrid(n);
  if (/pasado manana/.test(t)) r.dia = sumar(2);
  else if (/manana(?! por la| a la| de la)|\bmanana\b/.test(t) && !/por la manana|de la manana|esta manana/.test(t)) r.dia = sumar(1);
  else if (/\bhoy\b/.test(t)) r.dia = hoy;
  else {
    for (let i = 0; i < 7 && !r.dia; i++) { const d = sumar(i), n = sinTildes(DIAS_ES[new Date(d + 'T12:00Z').getUTCDay()]); if (new RegExp('\\b' + n + '\\b').test(t)) r.dia = d; }
    const f = /(\d{1,2})[\/-](\d{1,2})/.exec(t);
    if (!r.dia && f) { const y = hoy.slice(0, 4); r.dia = `${y}-${f[2].padStart(2, '0')}-${f[1].padStart(2, '0')}`; }
  }
  const tarde = /de la tarde|de la noche|por la tarde/.test(t), mananaH = /de la manana|por la manana/.test(t);
  const tt = t.replace(/\s+y media/g, ':30').replace(/\s+y cuarto/g, ':15').replace(/\s+menos cuarto/g, ':-15');
  const h = (x, y) => { let H = +x, M = y ? +y : 0; if (M < 0) { H -= 1; M = 60 + M; } if (tarde && H < 12) H += 12; else if (!mananaH && H < 9) H += 12; return H * 60 + M; };
  const T = String.raw`(\d{1,2})(?:[:.h](\-?\d{2}))?\s*(?:h\b|horas?\b)?`;
  const rango = new RegExp(String.raw`(?:de|desde|entre)\s+(?:las?\s+)?` + T + String.raw`\s*(?:a|hasta|y|-|al?)\s*(?:las?\s+)?` + T).exec(tt)
    || new RegExp(T + String.raw`\s*(?:-|a|hasta)\s*(?:las?\s+)?` + T).exec(tt);
  const desdeSolo = new RegExp(String.raw`(?:a partir de|desde)\s+(?:las?\s+)?` + T).exec(tt) || new RegExp(String.raw`\ba\s+las?\s+` + T).exec(tt);
  const hastaSolo = new RegExp(String.raw`hasta\s+(?:las?\s+)?` + T).exec(tt);
  if (rango && +rango[1] <= 23 && +rango[3] <= 23) {
    let a = h(rango[1], rango[2]), b = h(rango[3], rango[4]);
    if (b <= a && b + 720 <= REGLAS.fin) b += 720;
    r.desde = hhmm(a); r.hasta = hhmm(b); r.franja = true;
  } else {
    if (desdeSolo) r.desde = hhmm(h(desdeSolo[1], desdeSolo[2]));
    if (hastaSolo) { r.hasta = hhmm(h(hastaSolo[1], hastaSolo[2])); r.desde ??= '09:00'; r.franja = true; }
  }
  if (r.desde) {}
  else if (/por la manana|de la manana|esta manana/.test(t)) { r.desde = '09:00'; r.hasta = '14:00'; }
  else if (/por la tarde|de la tarde|esta tarde/.test(t)) { r.desde = '15:00'; r.hasta = '21:00'; }
  else if (/mediodia/.test(t)) { r.desde = '12:00'; r.hasta = '15:00'; }
  const sinHoras = rango ? tt.replace(rango[0], ' ') : tt;
  const d = /(\d+(?:[.,]\d+)?)\s*(?:h\b|hora)/.exec(sinHoras), mn = /(\d+)\s*min/.exec(sinHoras);
  if (/media hora/.test(t)) r.duracion_min = 30; else if (/\buna hora\b|\bhora\b(?!s)/.test(t) && !d) r.duracion_min = 60; else if (/dos horas/.test(t)) r.duracion_min = 120; else if (mn) r.duracion_min = +mn[1]; else if (d) r.duracion_min = Math.round(parseFloat(d[1].replace(',', '.')) * 60);
  if (/\baulas?\b|clase/.test(t) && !/cabin/.test(t)) r.zona = 'Aulas'; else if (/sotano/.test(t)) r.zona = 'Sótano'; else if (/primera planta|1ª|planta 1|1a planta/.test(t)) r.zona = '1ª planta'; else if (/segunda planta|2ª|planta 2|2a planta/.test(t)) r.zona = '2ª planta';
  return r;
}

async function entenderIA(env, txt, hoy, prev) {
  if (!env.AI) return {};
  const now = ahoraMin();
  const sys = `Eres el asistente de reservas de cabinas de estudio de un conservatorio. Hoy es ${DIAS_ES[new Date(hoy + 'T12:00Z').getUTCDay()]} ${hoy} (AAAA-MM-DD) y son las ${hhmm(now)}. Solo se puede reservar de 09:00 a 21:00, de hoy a 7 días vista. Extrae lo que pide el usuario y responde SOLO con un objeto JSON, sin texto alrededor: {"dia":"AAAA-MM-DD" o null,"desde":"HH:MM" o null,"hasta":"HH:MM" o null,"duracion_min":numero o null,"zona":"Sótano" o "1ª planta" o "2ª planta" o "Aulas" (si pide aula o clase, no cabina) o null}. Reglas: una hora suelta como "a las 5" es de la tarde (17:00); "mañana" es el día siguiente a hoy; "por la mañana" es 09:00-14:00; "por la tarde" 15:00-21:00. Si el usuario solo cambia un dato, conserva el resto del contexto anterior: ${JSON.stringify(prev || {})}.`;
  try {
    const out = await env.AI.run('@cf/meta/llama-3.1-8b-instruct', { messages: [{ role: 'system', content: sys }, { role: 'user', content: String(txt).slice(0, 400) }], max_tokens: 160, temperature: 0 });
    const m = /\{[\s\S]*\}/.exec(String(out.response ?? out.result?.response ?? ''));
    return m ? JSON.parse(m[0]) : {};
  } catch { return {}; }
}

async function asistente(env, s, body) {
  const txt = String(body.texto || '').trim();
  if (!txt) throw new HttpErr(400, 'Escribe lo que necesitas');
  const hoy = hoyMadrid(0), prev = body.prev || {};
  const simple = entenderSimple(txt, hoy), ia = await entenderIA(env, txt, hoy, prev);
  const pideAlgo = /cabin|libre|reserv|hora|hoy|manana|mañana|tarde|noche|lunes|martes|miercoles|miércoles|jueves|viernes|sabado|sábado|domingo|\d/i.test(txt);
  if (!pideAlgo) return { texto: 'Dime qué necesitas, por ejemplo: «una cabina libre mañana de 17 a 19», «un aula el martes por la mañana» o «algo en el sótano hoy por la tarde». Te digo lo que hay libre y tú eliges.', opciones: [], intent: prev };
  // La IA propone; lo que no entienda se completa con el análisis simple; lo que falte, con la conversación anterior
  const v = (k) => (['desde', 'hasta'].includes(k) && simple.desde ? simple[k] ?? null : null) ?? ia[k] ?? simple[k] ?? prev[k] ?? null;
  const meter = { dia: v('dia'), desde: v('desde'), hasta: v('hasta'), duracion_min: v('duracion_min'), zona: v('zona') };
  let dia = /^\d{4}-\d{2}-\d{2}$/.test(String(meter.dia)) ? meter.dia : hoy;
  const max = hoyMadrid(REGLAS.antelacion);
  if (dia < hoy) dia = hoy;
  if (dia > max) return { texto: `Solo se puede reservar con ${REGLAS.antelacion} días de antelación: hasta el ${fechaLarga(max)}.`, opciones: [], intent: { ...meter, dia: max } };
  let desde = aMinutos(meter.desde), hasta = aMinutos(meter.hasta);
  const ahora = ahoraMin();
  if (desde == null) desde = REGLAS.inicio;
  if (dia === hoy) desde = Math.max(desde, Math.ceil(ahora / 30) * 30);
  desde = Math.max(REGLAS.inicio, Math.min(desde, REGLAS.fin - 30));
  const puesta = hasta != null;
  if (hasta == null) hasta = REGLAS.fin;
  hasta = Math.min(REGLAS.fin, hasta);
  if (hasta <= desde) hasta = Math.min(REGLAS.fin, desde + 60);
  let dur = meter.duracion_min ? Math.max(30, Math.min(REGLAS.maxMin, Math.round(meter.duracion_min / 30) * 30)) : null;
  const zona = ['Sótano', '1ª planta', '2ª planta', 'Aulas'].includes(meter.zona) ? meter.zona : null;

  const info = analizar(await listadoS(s, dia), { textos: false });
  const cabs = info.aulas.filter(a => !a.bloq && (!zona || zonaDe(a.n) === zona));
  const buscar = (d0, h0) => {
    const res = [];
    for (const a of cabs) {
      let ini = null;
      const cerrar = fin => {
        if (ini == null) return;
        const largo = fin - ini, necesita = dur || 30;
        if (largo >= necesita) res.push({ c: a.c, n: a.n, z: zonaDe(a.n), dia, ini: hhmm(ini), fin: hhmm(dur ? ini + dur : Math.min(fin, ini + REGLAS.maxMin)), largo });
        ini = null;
      };
      for (let t = d0; t < h0; t += 30) {
        const pasado = dia === hoy && t + 30 <= ahora;
        if (!pasado && libre(info, a.c, t, t + 30)) { if (ini == null) ini = t; } else cerrar(t);
      }
      cerrar(h0);
    }
    return res.sort((x, y) => x.ini.localeCompare(y.ini) || (x.z === 'Aulas') - (y.z === 'Aulas') || y.largo - x.largo || x.n.localeCompare(y.n, 'es', { numeric: true }));
  };
  let opciones = buscar(desde, hasta);
  const franja = `de ${hhmm(desde)} a ${hhmm(hasta)}`, donde = zona ? (zona === 'Aulas' ? ' en aulas' : ` en ${zona}`) : '';
  const intent = { dia, desde: hhmm(desde), hasta: puesta ? hhmm(hasta) : null, duracion_min: dur, zona };
  const resumen = l => { const por = {}; for (const o of l) por[o.z] = (por[o.z] || new Set()).add(o.c); return Object.entries(por).map(([z, c]) => `${c.size} en ${z}`).join(', '); };
  const unicas = l => { const v = new Set(); return l.filter(o => !v.has(o.c) && v.add(o.c)); };
  if (puesta) opciones.sort((x, y) => y.largo - x.largo || x.ini.localeCompare(y.ini) || (x.z === 'Aulas') - (y.z === 'Aulas'));
  if (opciones.length) {
    const u = unicas(opciones), enteras = u.filter(o => o.largo >= Math.min(hasta - desde, REGLAS.maxMin));
    if (puesta) return { texto: `El ${fechaLarga(dia)} ${franja}${donde}: ${enteras.length ? enteras.length + (enteras.length === 1 ? ' espacio libre toda la franja' : ' espacios libres toda la franja') : 'ningún espacio libre la franja entera'}${u.length > enteras.length ? (enteras.length ? ' y ' : ', pero hay ') + (u.length - enteras.length) + ' con hueco parcial' : ''}. Estas son las opciones dentro de ese horario:`, opciones: u.slice(0, 8), intent };
    return { texto: `El ${fechaLarga(dia)}${puesta || dia !== hoy ? ' ' + franja : ' desde las ' + hhmm(desde)}${donde} hay ${u.length} ${u.length === 1 ? 'espacio libre' : 'espacios libres'} (${resumen(u)}). Te propongo estas; pulsa Reservar en la que quieras:`, opciones: u.slice(0, 8), intent };
  }
  // sin hueco: alternativas en el resto del día
  const alt = unicas(buscar(REGLAS.inicio, REGLAS.fin)).slice(0, 5);
  if (alt.length) return { texto: `El ${fechaLarga(dia)} ${franja}${donde} no queda ningún espacio libre${dur ? ' para ' + dur + ' min seguidos' : ''}. Ese mismo día hay hueco a otras horas:`, opciones: alt, intent };
  return { texto: `El ${fechaLarga(dia)} no queda ningún espacio libre${donde}. Prueba con otro día.`, opciones: [], intent };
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
