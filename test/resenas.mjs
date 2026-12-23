// Pruebas de resenas.js: el botón "Dejar reseña" pasa por el servidor, anota el toque y va a Google.
import { createRequire } from 'node:module';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
const require = createRequire(import.meta.url);
const aqui = path.dirname(fileURLToPath(import.meta.url));
const R = require(path.join(aqui, '..', 'resenas.js'));
let pasadas = 0, falladas = 0;
const ok = (c, m, x) => { if (c) { pasadas++; console.log('  ✓', m); } else { falladas++; console.log('  ✗', m, x !== undefined ? JSON.stringify(x) : ''); } };
const eq = (a, b, m) => ok(JSON.stringify(a) === JSON.stringify(b), m, { got: a, want: b });
const CHROME = 'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131 Mobile Safari/537.36';

console.log('═══ reglas ═══');
{
  eq(['ab12cd34', 'abcdefgh12345678', 'ABC12345', 'ab1', 'ab12cd34!', '../../etc'].map(R.codigoValido), [true, true, false, false, false, false], 'sólo códigos de la app (minúsculas y números, 8 a 16)');
  eq([CHROME, 'WhatsApp/2.24.1 A', 'facebookexternalhit/1.1', 'Googlebot', 'curl/8', ''].map(R.esRobot), [false, true, true, true, true, true], 'la vista previa de WhatsApp y los robots no cuentan como toque');
}
console.log('═══ registro ═══');
{
  const archivo = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'resena-')), 't.json');
  let t = Date.parse('2026-12-24T14:00:00Z');
  const r = R.crearRegistro({ archivo, ahora: () => t });
  ok(r.anotar('ab12cd34'), 'anota un toque');
  t += 60000; r.anotar('ab12cd34');
  ok(!r.anotar('MALO'), 'un código inválido no se anota');
  eq(r.lista().map(x => [x.codigo, x.primero, x.veces]), [['ab12cd34', '2026-12-24T14:00:00.000Z', 2]], 'dos toques del mismo cliente: una sola fila con la primera vez');
  eq(r.lista('2026-12-25').length, 0, 'filtro por fecha (desde)');
  await new Promise(res => setTimeout(res, 2300));
  const r2 = R.crearRegistro({ archivo, ahora: () => t });
  eq(r2.lista().map(x => x.codigo), ['ab12cd34'], 'sobrevive a un reinicio del servidor (archivo)');
  const r3 = R.crearRegistro({ archivo, ahora: () => t + 200 * 86400000 });
  eq(r3.cantidad, 0, 'los toques de más de 4 meses se descartan');
}
console.log('═══ rutas ═══');
{
  process.env.ARCA_ENV = 'homologacion'; process.env.ENTITY1_CERT = 'eA=='; process.env.ENTITY1_KEY = 'eA==';
  process.env.ARCA_API_KEY = 'clave-de-prueba';
  process.env.RESENA_ARCHIVO = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'resena-')), 't.json');
  const S = require(path.join(aqui, '..', 'server.js'));
  const srv = S.app.listen(0); const base = 'http://127.0.0.1:' + srv.address().port;
  const ir = (ruta, ua) => fetch(base + ruta, { redirect: 'manual', headers: ua ? { 'user-agent': ua } : {} });
  const r1 = await ir('/r/ab12cd34', CHROME);
  eq([r1.status, r1.headers.get('location'), r1.headers.get('cache-control')], [302, R.GOOGLE_POR_DEFECTO, 'no-store'], 'el cliente termina en la página de reseñas de Google');
  const r2 = await ir('/r/zz99zz99', 'WhatsApp/2.24.1 A');
  eq([r2.status, r2.headers.get('location')], [302, R.GOOGLE_POR_DEFECTO], 'la vista previa también va a Google (pero no se anota)');
  const r3 = await ir('/r/<script>', CHROME);
  eq(r3.status, 302, 'código raro: igual va a Google, nunca una página de error');
  const sin = await fetch(base + '/api/resena/clics');
  eq(sin.status, 401, 'la lista de toques pide sesión');
  const con = await (await fetch(base + '/api/resena/clics', { headers: { 'x-api-key': 'clave-de-prueba' } })).json();
  eq([con.success, con.clics.map(c => c.codigo)], [true, ['ab12cd34']], 'la app ve sólo el toque del cliente (no el de la vista previa)');
  const h = await (await fetch(base + '/api/health')).json();
  ok(/^v19/.test(h.version), 'la facturación sigue respondiendo (health v19)', h);
  srv.close();
}
console.log(`\n══════ RESEÑAS: ${pasadas} pasadas, ${falladas} falladas ══════`);
process.exit(falladas ? 1 : 0);
