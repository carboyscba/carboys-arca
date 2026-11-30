// ══════════════════════════════════════════════════════════════════
// mensajes.js — WhatsApp por la vía OFICIAL (Bird → API de Meta)
// ──────────────────────────────────────────────────────────────────
// Motor único de mensajería de CarBoys (decisión del dueño, 2026-11-27):
// todo WhatsApp del sistema sale por acá; WAHA (no oficial) se retira.
// El número del taller sigue funcionando en el teléfono (coexistencia).
//
// Este servidor es la única pieza que conoce la clave de Bird. La app le
// pide "mandá esto" con la sesión de Google del usuario (mismo `auth` que
// la facturación) y nunca ve la clave.
//
// Reglas de WhatsApp que este módulo respeta y explica en castellano:
//   · A quien no escribió en las últimas 24 h sólo se le puede mandar una
//     PLANTILLA aprobada por Meta. Texto libre, imagen o PDF sueltos sólo
//     dentro de esas 24 h (si no, Bird responde E15044).
//   · Los archivos van por URL pública https: se suben antes con /archivo.
//
// Variables de entorno (Railway):
//   BIRD_API_KEY     clave de workspace de Bird (bk_us1_… o bk_eu1_…)
//   BIRD_WA_NUMERO   el número del taller en formato internacional (+549351…)
//   BIRD_API_URL     opcional; si falta se deduce de la clave
// Sin BIRD_API_KEY el módulo queda apagado: responde 503 y no rompe nada.
// ══════════════════════════════════════════════════════════════════
'use strict';

const limpiarNumero = (n) => { const d = String(n == null ? '' : n).replace(/\D/g, ''); return d ? '+' + d : ''; };
// Teléfono de WhatsApp válido: Argentina móvil 549 + 10 dígitos; exterior 8 a 15.
const numeroValido = (e164) => { const d = String(e164 || '').replace(/\D/g, ''); if (d.startsWith('549')) return d.length === 13; if (d.startsWith('54')) return false; return d.length >= 8 && d.length <= 15; };
const urlPublica = (u) => /^https:\/\/[^\s]+$/i.test(String(u || ''));

function crearConfig(env = process.env) {
  const apiKey = String(env.BIRD_API_KEY || '').trim();
  const region = (/^b[km]_([a-z0-9]+)_/.exec(apiKey) || [])[1] || 'us1';
  return {
    apiKey,
    numero: limpiarNumero(env.BIRD_WA_NUMERO),
    baseUrl: String(env.BIRD_API_URL || `https://${region}.platform.bird.com`).replace(/\/$/, ''),
    get configurado() { return !!this.apiKey && !!this.numero; },
    get faltan() { return [!this.apiKey && 'BIRD_API_KEY', !this.numero && 'BIRD_WA_NUMERO'].filter(Boolean); },
  };
}

// Errores de Bird / Meta → qué pasó, en castellano, y si conviene el plan B (abrir el chat a mano).
const ERRORES = {
  E15044: { codigo: 'ventana_cerrada', error: 'El cliente no escribió en las últimas 24 horas: sólo se le puede mandar una plantilla aprobada.' },
  WalletInsufficientBalance: { codigo: 'sin_saldo', error: 'No hay saldo en Bird: cargá saldo para que salgan los mensajes.' },
  WhatsAppInvalidRecipient: { codigo: 'telefono_invalido', error: 'El teléfono no es un número de WhatsApp válido.' },
  WhatsAppTemplateParameterMismatch: { codigo: 'plantilla_datos', error: 'Los datos enviados no coinciden con los que pide la plantilla.' },
  WhatsAppSenderNotFound: { codigo: 'numero_no_conectado', error: 'El número del taller no está conectado en Bird.' },
  WhatsAppSenderWABAMismatch: { codigo: 'numero_no_conectado', error: 'La plantilla no pertenece a la cuenta de WhatsApp del número del taller.' },
};
function traducirError(status, json) {
  const j = json || {};
  const code = String(j.code || (j.error && j.error.code) || '');
  const nombre = String(j.name || j.type || (j.error && (j.error.name || j.error.type)) || '');
  const detalle = String(j.message || j.detail || (j.error && j.error.message) || '').slice(0, 400);
  const conocido = ERRORES[code] || ERRORES[nombre] || (status === 402 ? ERRORES.WalletInsufficientBalance : null);
  if (conocido) return { ...conocido, status, detalle, birdCode: code || nombre };
  if (status === 403) return { codigo: 'clave_sin_permiso', error: 'A la clave de Bird le falta un permiso para esto. Se agrega en Bird → Platform tools → API keys (WhatsApp, WhatsApp management y Assets, en "write").', status, detalle, birdCode: code };
  if (status === 401) return { codigo: 'clave_invalida', error: 'Bird rechazó la clave del servidor (BIRD_API_KEY).', status, detalle, birdCode: code };
  if (status === 422) return { codigo: 'rechazado', error: 'Bird rechazó el mensaje: ' + (detalle || 'datos inválidos'), status, detalle, birdCode: code || nombre };
  if (status === 429) return { codigo: 'limite', error: 'Demasiados envíos seguidos: esperá un momento.', status, detalle, birdCode: code };
  return { codigo: 'error_bird', error: 'Bird no pudo procesar el pedido (' + status + ').', status, detalle, birdCode: code || nombre };
}

// Arma el cuerpo para POST /v1/whatsapp/messages a partir de lo que pide la app.
// Devuelve { cuerpo } o { error } (validación propia, antes de gastar una llamada).
function armarEnvio(pedido, numeroTaller) {
  const p = pedido || {};
  const to = limpiarNumero(p.to);
  if (!to || !numeroValido(to)) return { error: { codigo: 'telefono_invalido', error: 'El teléfono no tiene forma de WhatsApp: ' + (p.to || '(vacío)') } };
  const cuerpo = { to, from: numeroTaller };
  const tipos = ['plantilla', 'texto', 'documento', 'imagen'].filter(k => p[k]);
  if (tipos.length !== 1) return { error: { codigo: 'pedido_invalido', error: 'Hay que mandar exactamente una cosa: plantilla, texto, documento o imagen.' } };
  if (p.plantilla) {
    const t = p.plantilla;
    if (!/^[a-z0-9_]+$/.test(String(t.slug || ''))) return { error: { codigo: 'pedido_invalido', error: 'Falta el nombre de la plantilla.' } };
    const parametros = { ...(t.parametros || {}) };
    if (t.imagenUrl) { if (!urlPublica(t.imagenUrl)) return { error: { codigo: 'pedido_invalido', error: 'La imagen tiene que ser una dirección https pública.' } }; parametros.header_url = t.imagenUrl; }
    if (t.documentoUrl) { if (!urlPublica(t.documentoUrl)) return { error: { codigo: 'pedido_invalido', error: 'El documento tiene que ser una dirección https pública.' } }; parametros.header_url = t.documentoUrl; if (t.documentoNombre) parametros.header_filename = String(t.documentoNombre).slice(0, 200); }
    cuerpo.template = { slug: t.slug, ...(t.idioma ? { language: t.idioma } : {}), ...(Object.keys(parametros).length ? { parameters: parametros } : {}) };
  } else if (p.texto) {
    const body = String(p.texto).slice(0, 4096);
    if (!body.trim()) return { error: { codigo: 'pedido_invalido', error: 'El texto está vacío.' } };
    cuerpo.text = { body };
  } else {
    const m = p.documento || p.imagen;
    if (!urlPublica(m.url)) return { error: { codigo: 'pedido_invalido', error: 'El archivo tiene que ser una dirección https pública.' } };
    if (p.documento) cuerpo.document = { url: m.url, ...(m.nombre ? { filename: String(m.nombre).slice(0, 200) } : {}), ...(m.texto ? { caption: String(m.texto).slice(0, 1024) } : {}) };
    else cuerpo.image = { url: m.url, ...(m.texto ? { caption: String(m.texto).slice(0, 1024) } : {}) };
  }
  if (p.referencia) cuerpo.reference = String(p.referencia).slice(0, 255);
  if (Array.isArray(p.etiquetas) && p.etiquetas.length) {
    cuerpo.tags = p.etiquetas.slice(0, 20).map(e => ({ name: String(e.nombre || '').replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 32), value: String(e.valor || '').replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 64) })).filter(e => e.name && e.value);
  }
  if (p.datos && typeof p.datos === 'object') cuerpo.metadata = p.datos;
  return { cuerpo };
}

// Lo que la app necesita saber de un mensaje (enviado o recibido).
function resumirMensaje(m) {
  const x = m || {};
  const r = x.interactive_reply || null;
  const boton = r ? (r.button || r.quick_reply || r.list || {}) : null;
  return {
    id: x.id || x.whatsapp_id || '', direccion: x.direction || '', estado: x.status || '',
    de: (x.from && x.from.phone_number) || '', para: (x.to && x.to.phone_number) || '',
    nombre: (x.from && x.from.display_name) || '',
    creado: x.created_at || '', leido: x.read_at || '',
    texto: (x.text && x.text.body) || '',
    boton: boton ? { texto: boton.text || boton.title || '', clave: boton.slug || boton.payload || boton.id || '' } : null,
    plantilla: (x.template && x.template.slug) || '',
    respondeA: x.in_reply_to_message_id || '',
    referencia: x.reference || '',
    error: (x.last_error && (x.last_error.code || x.last_error.description)) || '',
  };
}
function resumirPlantilla(t) {
  const x = t || {};
  return { slug: x.slug || '', nombre: x.name || x.slug || '', categoria: x.category || '', estado: x.status || '', idiomas: x.available_languages || [], idiomaDefecto: x.default_language || '', enRevision: !!x.pending_version_id };
}

function crearCliente(cfg, fetchFn = fetch) {
  const llamar = async (method, ruta, { json, form, query, idem } = {}) => {
    const qs = query ? '?' + Object.entries(query).filter(([, v]) => v != null && v !== '').map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&') : '';
    const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), form ? 60000 : 20000);
    try {
      const res = await fetchFn(cfg.baseUrl + ruta + qs, {
        method, signal: ctrl.signal,
        headers: { Authorization: 'Bearer ' + cfg.apiKey, ...(json ? { 'Content-Type': 'application/json' } : {}), ...(idem ? { 'Idempotency-Key': String(idem).slice(0, 200) } : {}) },
        body: json ? JSON.stringify(json) : form,
      });
      let data = null; try { data = await res.json(); } catch { data = null; }
      return { ok: res.ok, status: res.status, data };
    } catch (e) {
      return { ok: false, status: 0, data: null, transporte: (e && e.name === 'AbortError') ? 'Bird no respondió a tiempo.' : 'No se pudo conectar con Bird.' };
    } finally { clearTimeout(t); }
  };
  const fallo = (r) => r.transporte ? { codigo: 'sin_conexion', error: r.transporte, status: 504 } : traducirError(r.status, r.data);
  return {
    async enviar(pedido) {
      const a = armarEnvio(pedido, cfg.numero);
      if (a.error) return { success: false, ...a.error, status: 400 };
      const r = await llamar('POST', '/v1/whatsapp/messages', { json: a.cuerpo, idem: pedido.idempotencia });
      if (!r.ok) return { success: false, ...fallo(r) };
      return { success: true, id: r.data && r.data.id, estado: (r.data && r.data.status) || 'accepted' };
    },
    async estado() {
      const r = await llamar('GET', '/v1/whatsapp/numbers', { query: { phone_number: cfg.numero } });
      if (!r.ok) return { success: false, ...fallo(r) };
      const n = ((r.data && r.data.data) || []).find(x => x.scope !== 'system') || null;
      return { success: true, numero: cfg.numero, conectado: !!n && n.status === 'connected', estadoNumero: n ? n.status : 'no_esta_en_bird', calidad: n ? (n.quality_rating || '') : '', nombre: n ? (n.name || '') : '' };
    },
    async plantillas() {
      const r = await llamar('GET', '/v1/whatsapp/templates', { query: { limit: 100 } });
      if (!r.ok) return { success: false, ...fallo(r) };
      return { success: true, plantillas: ((r.data && r.data.data) || []).filter(t => !/^bird_/.test(t.slug || '')).map(resumirPlantilla) };
    },
    async mensajes({ direccion, desde, telefono, referencia, cursor, limite } = {}) {
      const query = { limit: Math.min(100, parseInt(limite, 10) || 50), direction: direccion === 'inbound' || direccion === 'outbound' ? direccion : '', created_after: desde || '', reference: referencia || '', starting_after: cursor || '' };
      if (telefono) query[direccion === 'outbound' ? 'to' : 'from'] = limpiarNumero(telefono);
      const r = await llamar('GET', '/v1/whatsapp/messages', { query });
      if (!r.ok) return { success: false, ...fallo(r) };
      return { success: true, mensajes: ((r.data && r.data.data) || []).map(resumirMensaje), siguiente: (r.data && r.data.next_cursor) || '' };
    },
    async mensaje(id) {
      const r = await llamar('GET', '/v1/whatsapp/messages/' + encodeURIComponent(id));
      if (!r.ok) return { success: false, ...fallo(r) };
      return { success: true, mensaje: resumirMensaje(r.data) };
    },
    // Sube un PDF o una imagen a la biblioteca de Bird y devuelve su URL pública (lo que WhatsApp pide).
    async subirArchivo({ nombre, mimetype, base64 }) {
      const tipos = { 'application/pdf': 25 * 1000 * 1000, 'image/jpeg': 5 * 1024 * 1024, 'image/png': 5 * 1024 * 1024 };
      if (!tipos[mimetype]) return { success: false, codigo: 'archivo_invalido', error: 'Sólo se pueden mandar PDF, JPG o PNG.', status: 400 };
      let bytes; try { bytes = Buffer.from(String(base64 || ''), 'base64'); } catch { bytes = Buffer.alloc(0); }
      if (!bytes.length) return { success: false, codigo: 'archivo_invalido', error: 'El archivo llegó vacío.', status: 400 };
      if (bytes.length > tipos[mimetype]) return { success: false, codigo: 'archivo_grande', error: 'El archivo es demasiado grande para WhatsApp.', status: 400 };
      const form = new FormData();
      form.append('file', new Blob([bytes], { type: mimetype }), String(nombre || 'archivo').replace(/[^\w.\- ]/g, '_').slice(0, 120));
      const r = await llamar('POST', '/v1/assets', { form });
      if (!r.ok || !r.data || !r.data.url) return { success: false, ...fallo(r) };
      return { success: true, url: r.data.url, id: r.data.id };
    },
  };
}

// Engancha las rutas en la app de Express. `auth` y `rateLimit` son los de server.js.
function montar(app, { auth, rateLimit, quien = () => '', env = process.env, fetchFn } = {}) {
  const cfg = crearConfig(env);
  const cli = crearCliente(cfg, fetchFn || fetch);
  const limite = rateLimit || (() => (req, res, next) => next());
  const listo = (req, res, next) => cfg.configurado ? next() : res.status(503).json({ success: false, codigo: 'no_configurado', error: 'WhatsApp oficial todavía no está configurado en el servidor (falta ' + cfg.faltan.join(' y ') + ').' });
  const responder = (res, r) => res.status(r.success ? 200 : (r.status && r.status >= 400 ? (r.status === 402 || r.status === 422 ? 409 : r.status) : 502)).json(r);
  const ruta = (fn) => async (req, res) => { try { responder(res, await fn(req)); } catch (e) { console.error('[WA]', e && e.message); res.status(500).json({ success: false, codigo: 'error_interno', error: 'Error interno al hablar con WhatsApp.' }); } };

  app.get('/api/wa/estado', auth, async (req, res) => {
    if (!cfg.configurado) return res.json({ success: true, configurado: false, faltan: cfg.faltan });
    try { const r = await cli.estado(); res.json({ ...r, success: true, configurado: true, ...(r.success ? {} : { conectado: false, problema: r.error }) }); }
    catch (e) { res.json({ success: true, configurado: true, conectado: false, problema: 'No se pudo consultar a Bird.' }); }
  });
  app.get('/api/wa/plantillas', auth, listo, ruta(() => cli.plantillas()));
  app.get('/api/wa/mensajes', auth, listo, ruta((req) => cli.mensajes(req.query)));
  app.get('/api/wa/mensajes/:id', auth, listo, ruta((req) => cli.mensaje(req.params.id)));
  app.post('/api/wa/archivo', auth, listo, limite('wa-archivo', 60, 60000), ruta((req) => cli.subirArchivo(req.body || {})));
  app.post('/api/wa/enviar', auth, listo, limite('wa-enviar', 120, 60000), ruta(async (req) => {
    const r = await cli.enviar(req.body || {});
    console.log(`[WA] ${r.success ? 'enviado' : 'FALLO ' + r.codigo} → ${String((req.body || {}).to || '').slice(-4)} · ${(req.body || {}).plantilla ? 'plantilla ' + req.body.plantilla.slug : Object.keys(req.body || {}).find(k => ['texto', 'documento', 'imagen'].includes(k))} · ${quien(req)}`);
    return r;
  }));
  return { cfg, cli };
}

module.exports = { montar, crearConfig, crearCliente, armarEnvio, traducirError, resumirMensaje, resumirPlantilla, limpiarNumero, numeroValido };
