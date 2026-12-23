// ══════════════════════════════════════════════════════════════════
// listas.js — buscar las listas de precios de Borur y los vehículos de Wega
// ──────────────────────────────────────────────────────────────────
// Pedido del dueño (2026-12-23): que la actualización del cotizador sea
// automática el 10 de cada mes, y a pedido con el botón "Actualizar lista"
// cuando el vendedor avisa un aumento.
//
// Este servidor sólo BUSCA y GUARDA; la app compara y decide qué aplicar
// (con las mismas reglas y lectores que ya usa). Así:
//   · la tablet no puede bajar el Dropbox ni leer la web de Wega (el
//     navegador lo bloquea), el servidor sí;
//   · nada de esto toca la facturación: rutas aparte, y si algo falla
//     queda anotado en el estado sin afectar al resto.
//
// 1. Dropbox de Borur (carpeta pública, sin usuario): se baja cada carpeta
//    en zip y se sacan los tres archivos que usa el cotizador:
//       filtros  "Lista Completa Filtros y Accesorios.xls"  (Listas de precios)
//       kits     "OFERTAS Wega y WhatsApp Wega.xls"         (Promos y Ofertas Filtros…)
//       aceites  "Oferta Movimiento Mobil - <Mes> <Año>.xls" (Promos y Ofertas Mobil)
// 2. wega.com.ar/catalogo: marcas → modelos → la tabla de cada modelo
//    (motor, año y los filtros de cada tipo). La web no deja pedir más de
//    100 filas por vez, así que va modelo por modelo, de a uno y con pausa
//    (≈ 1.000 modelos, unos 25 minutos).
//
// Rutas (con la sesión de Google del taller):
//   POST /api/listas/revisar        { wega?: boolean } arranca la búsqueda
//   GET  /api/listas/estado         cómo va y qué encontró
//   GET  /api/listas/archivo/:cual  filtros | kits | aceites (el archivo tal cual)
//   GET  /api/listas/wega           la tabla de vehículos de la última recorrida
//
// Solo: el día 10 (o después, si ese día no se pudo) a partir de las 6 de
// la mañana, una vez por mes.
//
// Variables de entorno (Railway), todas opcionales:
//   LISTAS_DROPBOX_FILTROS / _KITS / _ACEITES   dirección de cada carpeta
//   LISTAS_DIR        dónde se guarda lo bajado (por defecto, carpeta temporal)
//   LISTAS_AUTO=0     apaga la búsqueda sola del día 10
// ══════════════════════════════════════════════════════════════════
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');

const RAIZ_DBX = 'https://www.dropbox.com/scl/fo/ysw0xxh5bkvzuhdyrmp8p';
const RLKEY = 'rlkey=65gdmle9zg4v9voyqbuazsoof';
const CARPETAS = {
  filtros: `${RAIZ_DBX}/AHPhiCrHJDSN-UntiDGSGM4/Listas%20de%20precios?${RLKEY}&dl=1`,
  kits: `${RAIZ_DBX}/ALW6pkVczgfNs2aLYpx9pdE/Promos%20y%20Ofertas%20Filtros%20y%20Accesorios?${RLKEY}&dl=1`,
  aceites: `${RAIZ_DBX}/APYlrKhjV0EKSyZAb3AaXz0/Promos%20y%20Ofertas%20Mobil?${RLKEY}&dl=1`,
};
// Qué archivo se busca en cada carpeta (por nombre, sin importar mayúsculas).
const ARCHIVOS = {
  filtros: /^lista completa filtros y accesorios\.xlsx?$/i,
  kits: /^ofertas wega y whatsapp wega\.xlsx?$/i,
  aceites: /^oferta movimiento mobil\b.*\.xlsx?$/i,
};
const CUALES = Object.keys(ARCHIVOS);

const WEGA = 'https://wega.com.ar';
const TIPOS_WEGA = { 1: 'Auto', 2: 'Utilitarios' };
const MAX_FILAS_WEGA = 100;           // la web corta ahí: si un modelo llega a 100, se avisa
const PAUSA_WEGA_MS = 400;            // entre pedido y pedido, para no cargar la web de Wega
const UA = 'Mozilla/5.0 (compatible; CarBoys-Cotizador/1.0)';

// ── Fecha y hora de Argentina (UTC−3, sin horario de verano) ──
const enArgentina = (ms) => new Date(ms - 3 * 3600000);
const mesArg = (ms) => enArgentina(ms).toISOString().slice(0, 7);

// ══════════════ ZIP ══════════════
// Lector mínimo de zip (lo que arma Dropbox): directorio central + deflate.
function leerZip(buf) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('el zip está incompleto (no tiene índice)');
  let total = buf.readUInt16LE(eocd + 10);
  let cd = buf.readUInt32LE(eocd + 16);
  // zip64 (más de 65.535 archivos o más de 4 GB): se lee el índice extendido
  if (cd === 0xffffffff || total === 0xffff) {
    const loc = eocd - 20;
    if (loc >= 0 && buf.readUInt32LE(loc) === 0x07064b50) {
      const z = Number(buf.readBigUInt64LE(loc + 8));
      if (buf.readUInt32LE(z) === 0x06064b50) { total = Number(buf.readBigUInt64LE(z + 32)); cd = Number(buf.readBigUInt64LE(z + 48)); }
    }
  }
  const entradas = [];
  let p = cd;
  for (let n = 0; n < total; n++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error('el índice del zip está dañado');
    const flags = buf.readUInt16LE(p + 8);
    const metodo = buf.readUInt16LE(p + 10);
    const hora = buf.readUInt16LE(p + 12), dia = buf.readUInt16LE(p + 14);
    let comprimido = buf.readUInt32LE(p + 20), tamano = buf.readUInt32LE(p + 24);
    const lNombre = buf.readUInt16LE(p + 28), lExtra = buf.readUInt16LE(p + 30), lComent = buf.readUInt16LE(p + 32);
    let local = buf.readUInt32LE(p + 42);
    const nombre = buf.slice(p + 46, p + 46 + lNombre).toString(flags & 0x800 ? 'utf8' : 'latin1');
    // campos zip64 en el "extra"
    let e = p + 46 + lNombre;
    const fin = e + lExtra;
    while (e + 4 <= fin) {
      const id = buf.readUInt16LE(e), lon = buf.readUInt16LE(e + 2);
      if (id === 0x0001) {
        let q = e + 4;
        if (tamano === 0xffffffff) { tamano = Number(buf.readBigUInt64LE(q)); q += 8; }
        if (comprimido === 0xffffffff) { comprimido = Number(buf.readBigUInt64LE(q)); q += 8; }
        if (local === 0xffffffff) { local = Number(buf.readBigUInt64LE(q)); }
      }
      e += 4 + lon;
    }
    const fecha = new Date(Date.UTC(1980 + (dia >> 9), ((dia >> 5) & 15) - 1, dia & 31, hora >> 11, (hora >> 5) & 63, (hora & 31) * 2));
    entradas.push({
      nombre, base: nombre.split('/').pop(), metodo, tamano,
      // La hora del zip es la hora local de Dropbox: sirve para ordenar, no como hora exacta.
      fecha: isNaN(fecha) ? null : fecha.toISOString().slice(0, 19),
      datos() {
        if (buf.readUInt32LE(local) !== 0x04034b50) throw new Error(`el zip está dañado en "${nombre}"`);
        const ini = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
        const crudo = buf.slice(ini, ini + comprimido);
        if (metodo === 0) return Buffer.from(crudo);
        if (metodo === 8) return zlib.inflateRawSync(crudo);
        throw new Error(`"${nombre}" viene comprimido de una forma que no conozco (${metodo})`);
      },
    });
    p += 46 + lNombre + lExtra + lComent;
  }
  return entradas;
}

// De todas las entradas, la que corresponde. Si hay varias (p. ej. dos meses
// de la oferta Mobil), la más nueva por fecha del archivo y, a igualdad, por nombre.
function elegirArchivo(entradas, rx) {
  const cand = entradas.filter(x => !x.nombre.endsWith('/') && rx.test(x.base));
  cand.sort((a, b) => String(b.fecha || '').localeCompare(String(a.fecha || '')) || b.base.localeCompare(a.base));
  return cand[0] || null;
}

// ══════════════ WEGA ══════════════
const desHtml = (s) => String(s || '')
  .replace(/<[^>]+>/g, '')
  .replace(/&nbsp;/g, ' ').replace(/&gt;/g, '>').replace(/&lt;/g, '<').replace(/&quot;/g, '"').replace(/&#0?39;/g, "'")
  .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
  .replace(/&amp;/g, '&')
  .replace(/\s+/g, ' ').trim();

// La tabla de resultados del catálogo. Columnas: Modelo, Motor, Año, Aire,
// Aceite, Combustible, Habitáculo, Otros, Caja automática, Kits, Accesorios.
// Cada casilla de filtros puede traer varios códigos (el primero es el principal).
function leerTablaWega(html) {
  const s = String(html || '');
  const marca = (/<strong>\s*Marca:\s*<\/strong>\s*([^<]+)/i.exec(s) || [])[1];
  const i = s.indexOf('<tbody'), f = s.indexOf('</tbody>', i);
  if (i < 0 || f < 0) return { marca: marca ? desHtml(marca) : null, filas: [], sinTabla: true };
  const cuerpo = s.slice(i, f);
  const filas = [];
  const rxFila = /<tr\b[^>]*>([\s\S]*?)<\/tr>/g;
  let m;
  while ((m = rxFila.exec(cuerpo))) {
    const celdas = [];
    const rxCelda = /<td\b([^>]*)>([\s\S]*?)<\/td>/g;
    let c;
    while ((c = rxCelda.exec(m[1]))) {
      const codigos = [...c[2].matchAll(/data-bs-titulo="([^"]+)"/g)].map(x => desHtml(x[1]));
      celdas.push(codigos.length ? codigos : desHtml(c[2]));
    }
    if (celdas.length < 7) continue;
    const t = (x) => (Array.isArray(x) ? x.join(' ') : x) || '';
    const cods = (x) => (Array.isArray(x) ? x : []);
    filas.push({
      modelo: t(celdas[0]), motor: t(celdas[1]), anio: t(celdas[2]),
      aire: cods(celdas[3]), aceite: cods(celdas[4]), combustible: cods(celdas[5]), habitaculo: cods(celdas[6]),
      otros: cods(celdas[7]), caja: cods(celdas[8]), kits: cods(celdas[9]),
    });
  }
  return { marca: marca ? desHtml(marca) : null, filas };
}

// Cliente de la web de Wega con su propia "galleta" de sesión: la web guarda
// el filtro elegido en la sesión y después muestra la tabla.
function clienteWega({ fetchImpl, dormir, pausa = PAUSA_WEGA_MS }) {
  const galletas = new Map();
  const tomar = (r) => {
    const lista = typeof r.headers.getSetCookie === 'function' ? r.headers.getSetCookie() : [r.headers.get('set-cookie')].filter(Boolean);
    for (const g of lista) { const [kv] = String(g).split(';'); const k = kv.split('=')[0].trim(); if (k) galletas.set(k, kv.trim()); }
  };
  const cab = (extra = {}) => ({ 'User-Agent': UA, ...(galletas.size ? { Cookie: [...galletas.values()].join('; ') } : {}), ...extra });
  async function pedir(url, opciones = {}, intentos = 3) {
    let ultimo;
    for (let n = 1; n <= intentos; n++) {
      try {
        await dormir(pausa);
        const r = await fetchImpl(url, { redirect: 'manual', ...opciones, headers: cab(opciones.headers), signal: AbortSignal.timeout(30000) });
        tomar(r);
        if (r.status >= 500 || r.status === 429) throw new Error(`Wega respondió ${r.status}`);
        return r;
      } catch (e) { ultimo = e; await dormir(2000 * n); }
    }
    throw ultimo;
  }
  const form = (o) => new URLSearchParams(o).toString();
  const ajax = async (ruta, datos) => {
    const r = await pedir(`${WEGA}${ruta}`, { method: 'POST', body: form(datos), headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8', 'X-Requested-With': 'XMLHttpRequest' } });
    const j = await r.json();
    if (!Array.isArray(j)) throw new Error(`Wega devolvió algo raro en ${ruta}`);
    return j.filter(x => x && x.id != null && x.label).map(x => ({ id: x.id, label: String(x.label).trim() }));
  };
  return {
    async iniciar() { await pedir(`${WEGA}/catalogo`); },
    marcas: (tipo) => ajax('/catalogo/marcas/ajax/listar/productos', { id: tipo }),
    modelos: (tipo, marca) => ajax('/catalogo/modelos/ajax/listar/productos', { id: marca, tv: tipo }),
    async tabla(tipo, marca, modelo) {
      await pedir(`${WEGA}/catalogo`, { method: 'POST', body: form({ 'filtros_front_filter[tipo_vehiculo]': tipo, 'filtros_front_filter[marca]': marca, 'filtros_front_filter[modelo]': modelo }), headers: { 'Content-Type': 'application/x-www-form-urlencoded' } });
      const r = await pedir(`${WEGA}/catalogo`);
      return leerTablaWega(await r.text());
    },
  };
}

// ══════════════ ESTADO Y TRABAJOS ══════════════
function crearListas({ dir, fetchImpl = globalThis.fetch, ahora = () => Date.now(), dormir = (ms) => new Promise(r => setTimeout(r, ms)), carpetas = CARPETAS, pausaWega } = {}) {
  fs.mkdirSync(dir, { recursive: true });
  const ruta = (n) => path.join(dir, n);
  const guardarJson = (n, d) => { const tmp = ruta(n) + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(d)); fs.renameSync(tmp, ruta(n)); };
  const leerJson = (n) => { try { return JSON.parse(fs.readFileSync(ruta(n), 'utf8')); } catch { return null; } };
  const iso = () => new Date(ahora()).toISOString();

  const estado = leerJson('estado.json') || { dropbox: { estado: 'nunca' }, wega: { estado: 'nunca' } };
  // Si el servidor se reinició a mitad de camino, eso quedó cortado.
  for (const k of ['dropbox', 'wega']) if (estado[k] && estado[k].estado === 'buscando') estado[k] = { ...estado[k], estado: 'error', error: 'se cortó (el servidor se reinició)' };
  const anotar = (k, cambios) => { estado[k] = { ...estado[k], ...cambios }; guardarJson('estado.json', estado); };

  async function revisarDropbox(por) {
    if (estado.dropbox.estado === 'buscando') return;
    anotar('dropbox', { estado: 'buscando', inicio: iso(), fin: null, error: null, por: por || null });
    try {
      const archivos = [];
      const errores = [];
      for (const cual of CUALES) {
        try {
          const r = await fetchImpl(carpetas[cual], { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(180000) });
          if (!r.ok) throw new Error(`Dropbox respondió ${r.status}`);
          const zip = Buffer.from(await r.arrayBuffer());
          const elegido = elegirArchivo(leerZip(zip), ARCHIVOS[cual]);
          if (!elegido) throw new Error('no encontré el archivo en la carpeta');
          const datos = elegido.datos();
          fs.writeFileSync(ruta(`${cual}.bin`), datos);
          archivos.push({ cual, nombre: elegido.base, fecha: elegido.fecha, tamano: datos.length, huella: crypto.createHash('sha256').update(datos).digest('hex').slice(0, 16) });
        } catch (e) {
          errores.push(`${cual}: ${e.message}`);
          // Que no quede el archivo de la vez anterior mezclado con los nuevos.
          fs.rmSync(ruta(`${cual}.bin`), { force: true });
        }
      }
      anotar('dropbox', { estado: errores.length === CUALES.length ? 'error' : 'listo', fin: iso(), archivos, error: errores.length ? errores.join(' · ') : null });
      console.log(`[LISTAS] Dropbox: ${archivos.map(a => a.nombre).join(', ') || 'nada'}${errores.length ? ' · ⚠️ ' + errores.join(' · ') : ''}`);
    } catch (e) {
      anotar('dropbox', { estado: 'error', fin: iso(), error: e.message });
      console.warn('[LISTAS] Dropbox:', e.message);
    }
  }

  async function recorrerWega(por) {
    if (estado.wega.estado === 'buscando') return;
    anotar('wega', { estado: 'buscando', inicio: iso(), fin: null, error: null, por: por || null, hechos: 0, total: null });
    try {
      const w = clienteWega({ fetchImpl, dormir, pausa: pausaWega });
      await w.iniciar();
      const pendientes = [];
      for (const tipo of Object.keys(TIPOS_WEGA)) {
        for (const marca of await w.marcas(tipo)) {
          for (const modelo of await w.modelos(tipo, marca.id)) pendientes.push({ tipo: Number(tipo), marca, modelo });
        }
      }
      if (pendientes.length < 100) throw new Error(`Wega devolvió sólo ${pendientes.length} modelos (se esperaban ~1.000)`);
      anotar('wega', { total: pendientes.length });
      const modelos = [], fallas = [], llenos = [];
      let n = 0;
      for (const p of pendientes) {
        try {
          const t = await w.tabla(p.tipo, p.marca.id, p.modelo.id);
          if (t.filas.length >= MAX_FILAS_WEGA) llenos.push(`${p.marca.label} ${p.modelo.label}`);
          modelos.push({ tipo: TIPOS_WEGA[p.tipo], marca: p.marca.label, modelo: p.modelo.label, filas: t.filas });
        } catch (e) { fallas.push(`${p.marca.label} ${p.modelo.label}: ${e.message}`); }
        if (++n % 20 === 0) anotar('wega', { hechos: n });
      }
      if (fallas.length > pendientes.length * 0.1) throw new Error(`fallaron ${fallas.length} de ${pendientes.length} modelos (${fallas.slice(0, 3).join(' · ')})`);
      const resultado = { fecha: iso(), modelos };
      guardarJson('wega.json', resultado);
      const filas = modelos.reduce((s, m) => s + m.filas.length, 0);
      anotar('wega', { estado: 'listo', fin: iso(), hechos: n, modelos: modelos.length, filas, fallas: fallas.slice(0, 20), cantidadFallas: fallas.length, llenos });
      console.log(`[LISTAS] Wega: ${modelos.length} modelos, ${filas} filas${fallas.length ? `, ${fallas.length} fallas` : ''}`);
    } catch (e) {
      anotar('wega', { estado: 'error', fin: iso(), error: e.message });
      console.warn('[LISTAS] Wega:', e.message);
    }
  }

  // Lo que se muestra: sin rutas internas.
  const verEstado = () => JSON.parse(JSON.stringify(estado));

  // ¿Toca la búsqueda sola? El 10 de cada mes (o después, si ese día no se
  // pudo), desde las 6 de la mañana, una sola vez por mes.
  const tocaSola = () => {
    const a = enArgentina(ahora());
    if (a.getUTCDate() < 10 || a.getUTCHours() < 6) return false;
    const mes = mesArg(ahora());
    const hecho = (k) => estado[k] && estado[k].estado === 'listo' && estado[k].fin && mesArg(Date.parse(estado[k].fin)) === mes;
    const intentado = (k) => estado[k] && estado[k].inicio && mesArg(Date.parse(estado[k].inicio)) === mes && ahora() - Date.parse(estado[k].inicio) < 6 * 3600000;
    return { dropbox: !hecho('dropbox') && !intentado('dropbox'), wega: !hecho('wega') && !intentado('wega') };
  };

  return {
    revisarDropbox, recorrerWega, verEstado, tocaSola,
    archivo: (cual) => (CUALES.includes(cual) && fs.existsSync(ruta(`${cual}.bin`)) ? fs.readFileSync(ruta(`${cual}.bin`)) : null),
    wega: () => leerJson('wega.json'),
  };
}

// Engancha las rutas en la app de Express. `auth` y `quien` son los de server.js.
function montar(app, { auth, quien = () => null, json = (req, res, next) => next(), env = process.env, listas } = {}) {
  const L = listas || crearListas({ dir: env.LISTAS_DIR || path.join(os.tmpdir(), 'carboys-listas'), carpetas: {
    filtros: env.LISTAS_DROPBOX_FILTROS || CARPETAS.filtros,
    kits: env.LISTAS_DROPBOX_KITS || CARPETAS.kits,
    aceites: env.LISTAS_DROPBOX_ACEITES || CARPETAS.aceites,
  } });

  app.post('/api/listas/revisar', auth, json, (req, res) => {
    // Quién lo pidió, como lo muestra la app ("a pedido · Juan"); nunca el correo.
    const nombre = String((req.body && req.body.por) || '').replace(/[^\p{L}\p{N} ._-]/gu, '').trim().slice(0, 40);
    const por = nombre ? `a pedido · ${nombre}` : 'a pedido';
    console.log(`[LISTAS] búsqueda pedida por ${quien(req)}`);
    // Primero los precios (segundos); la web de Wega va después y tarda.
    const wega = !(req.body && req.body.wega === false);
    (async () => { await L.revisarDropbox(por); if (wega) await L.recorrerWega(por); })().catch(e => console.warn('[LISTAS]', e.message));
    res.json({ success: true, estado: L.verEstado() });
  });
  app.get('/api/listas/estado', auth, (req, res) => res.json({ success: true, estado: L.verEstado() }));
  app.get('/api/listas/archivo/:cual', auth, (req, res) => {
    const cual = String(req.params.cual || '');
    const datos = L.archivo(cual);
    if (!datos) return res.status(404).json({ success: false, error: 'Todavía no se bajó ese archivo. Tocá "Actualizar lista".' });
    const meta = ((L.verEstado().dropbox || {}).archivos || []).find(a => a.cual === cual) || {};
    res.set('Content-Type', 'application/vnd.ms-excel');
    res.set('Cache-Control', 'no-store');
    res.set('X-Nombre', encodeURIComponent(meta.nombre || cual));
    res.set('X-Fecha', meta.fecha || '');
    res.set('Access-Control-Expose-Headers', 'X-Nombre, X-Fecha');
    res.send(datos);
  });
  app.get('/api/listas/wega', auth, (req, res) => {
    const w = L.wega();
    if (!w) return res.status(404).json({ success: false, error: 'Todavía no se recorrió la web de Wega.' });
    res.set('Cache-Control', 'no-store');
    res.json({ success: true, ...w });
  });

  // Solo, una vez por mes (se fija cada 15 minutos).
  if (env.LISTAS_AUTO !== '0') {
    const t = setInterval(() => {
      const toca = L.tocaSola();
      if (!toca) return;
      (async () => {
        if (toca.dropbox) await L.revisarDropbox('automático (día 10)');
        if (toca.wega) await L.recorrerWega('automático (día 10)');
      })().catch(e => console.warn('[LISTAS]', e.message));
    }, 15 * 60000);
    if (t.unref) t.unref();
  }
  return { listas: L };
}

module.exports = { montar, crearListas, leerZip, elegirArchivo, leerTablaWega, clienteWega, ARCHIVOS, CARPETAS, mesArg };
