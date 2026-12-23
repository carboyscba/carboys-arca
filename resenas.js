// ══════════════════════════════════════════════════════════════════
// resenas.js — el botón "Dejar reseña" del WhatsApp
// ──────────────────────────────────────────────────────────────────
// Pedido del dueño (2026-12-23): saber si el cliente tocó el link de la
// reseña de Google. Si lo tocó, no se le vuelve a pedir nunca; si no, se
// le vuelve a pedir en la próxima visita.
//
// Ni Bird ni WhatsApp avisan cuando alguien toca un botón con link. Por
// eso el botón no apunta directo a Google sino acá:
//     https://<este servidor>/r/<código del cliente>
// Este servidor anota "tal código tocó" y en el acto lo manda a la página
// de reseñas de Google. El cliente no nota la diferencia.
//
// La app (con la sesión de Google del taller) lee los toques con
// GET /api/resena/clics y los guarda en la nube. Acá sólo quedan como
// respaldo hasta que la app los lea (en memoria y en un archivo).
//
// Variables de entorno (Railway), todas opcionales:
//   RESENA_GOOGLE_URL   adónde va el cliente (por defecto, la de CarBoys)
//   RESENA_ARCHIVO      dónde se guardan los toques (por defecto, carpeta temporal)
// ══════════════════════════════════════════════════════════════════
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

const GOOGLE_POR_DEFECTO = 'https://g.page/r/CR74QFeGBp-YEBM/review';
const DIA = 86400000;
const DIAS_GUARDADO = 120;        // un toque se guarda 4 meses (la app lo lee en minutos)
const MAX_CODIGOS = 20000;        // tope: que nadie pueda llenar el disco inventando códigos

// Los códigos los genera la app: letras minúsculas y números, de 8 a 16.
const codigoValido = (c) => /^[a-z0-9]{8,16}$/.test(String(c || ''));

// WhatsApp, Facebook y otros programas abren el link solos para armar la
// vista previa: eso no es un cliente tocando el botón.
const esRobot = (ua) => {
  const s = String(ua || '');
  return !s.trim() || /bot|crawl|spider|preview|facebookexternalhit|facebot|whatsapp|telegram|slack|discord|skype|curl|wget|python|java\/|okhttp|go-http|headless|lighthouse|monitor/i.test(s);
};

function crearRegistro({ archivo, ahora = () => Date.now() } = {}) {
  const toques = new Map();   // codigo → { primero, ultimo, veces }
  let pendiente = null;
  const limpiar = () => {
    const tope = ahora() - DIAS_GUARDADO * DIA;
    for (const [c, t] of toques) if (Date.parse(t.ultimo) < tope) toques.delete(c);
  };
  if (archivo) {
    try {
      const datos = JSON.parse(fs.readFileSync(archivo, 'utf8'));
      (Array.isArray(datos) ? datos : []).forEach(t => { if (t && codigoValido(t.codigo) && t.primero) toques.set(t.codigo, { primero: t.primero, ultimo: t.ultimo || t.primero, veces: Number(t.veces) || 1 }); });
      limpiar();
    } catch (e) { if (e.code !== 'ENOENT') console.warn('[RESEÑA] no se pudo leer el archivo de toques:', e.message); }
  }
  // Se guarda al rato (no en cada toque) y de forma segura: archivo nuevo y después se reemplaza.
  const guardar = () => {
    if (!archivo || pendiente) return;
    pendiente = setTimeout(() => {
      pendiente = null;
      try {
        const tmp = archivo + '.tmp';
        fs.writeFileSync(tmp, JSON.stringify(lista()));
        fs.renameSync(tmp, archivo);
      } catch (e) { console.warn('[RESEÑA] no se pudo guardar el archivo de toques:', e.message); }
    }, 2000);
    if (pendiente.unref) pendiente.unref();
  };
  const lista = (desde) => {
    const out = [];
    for (const [codigo, t] of toques) if (!desde || t.ultimo >= desde) out.push({ codigo, ...t });
    return out.sort((a, b) => a.primero.localeCompare(b.primero));
  };
  return {
    anotar(codigo) {
      if (!codigoValido(codigo)) return false;
      const cuando = new Date(ahora()).toISOString();
      const t = toques.get(codigo);
      if (t) { t.ultimo = cuando; t.veces++; }
      else {
        if (toques.size >= MAX_CODIGOS) limpiar();
        if (toques.size >= MAX_CODIGOS) return false;
        toques.set(codigo, { primero: cuando, ultimo: cuando, veces: 1 });
      }
      guardar();
      return true;
    },
    lista,
    get cantidad() { return toques.size; },
  };
}

// Engancha las rutas en la app de Express. `auth` es el de server.js.
function montar(app, { auth, env = process.env, registro } = {}) {
  const destino = /^https:\/\/[^\s]+$/i.test(String(env.RESENA_GOOGLE_URL || '')) ? String(env.RESENA_GOOGLE_URL) : GOOGLE_POR_DEFECTO;
  const reg = registro || crearRegistro({ archivo: env.RESENA_ARCHIVO || path.join(os.tmpdir(), 'carboys-resena-toques.json') });
  // Freno contra abusos: más de 300 toques por minuto no se anotan (igual se redirige).
  let minuto = 0, enEsteMinuto = 0;
  const hayLugar = () => { const m = Math.floor(Date.now() / 60000); if (m !== minuto) { minuto = m; enEsteMinuto = 0; } return ++enEsteMinuto <= 300; };

  // Público (lo toca el cliente desde WhatsApp). Pase lo que pase, termina en Google:
  // un código raro, un robot o un error nunca dejan al cliente en una página en blanco.
  app.get('/r/:codigo', (req, res) => {
    const codigo = String(req.params.codigo || '').toLowerCase();
    try {
      if (req.method === 'GET' && !esRobot(req.get('user-agent')) && hayLugar() && reg.anotar(codigo)) console.log(`[RESEÑA] tocó el link · ${codigo.slice(0, 3)}…`);
    } catch (e) { console.warn('[RESEÑA]', e && e.message); }
    res.set('Cache-Control', 'no-store');
    res.redirect(302, destino);
  });

  // Para la app: los toques desde una fecha (ISO). Con la sesión de Google del taller.
  app.get('/api/resena/clics', auth, (req, res) => {
    const desde = /^\d{4}-\d{2}-\d{2}/.test(String(req.query.desde || '')) ? String(req.query.desde) : '';
    res.json({ success: true, clics: reg.lista(desde) });
  });
  return { registro: reg, destino };
}

module.exports = { montar, crearRegistro, codigoValido, esRobot, GOOGLE_POR_DEFECTO };
