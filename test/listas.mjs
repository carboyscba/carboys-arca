// Pruebas de listas.js: bajar las listas del Dropbox de Borur y recorrer la web de Wega (sin internet: todo simulado).
import { createRequire } from 'node:module';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
const require = createRequire(import.meta.url);
const aqui = path.dirname(fileURLToPath(import.meta.url));
const L = require(path.join(aqui, '..', 'listas.js'));
let pasadas = 0, falladas = 0;
const ok = (c, m, x) => { if (c) { pasadas++; console.log('  ✓', m); } else { falladas++; console.log('  ✗', m, x !== undefined ? JSON.stringify(x) : ''); } };
const eq = (a, b, m) => ok(JSON.stringify(a) === JSON.stringify(b), m, { got: a, want: b });
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'listas-'));

// Un zip como los que arma Dropbox (entradas comprimidas y una guardada tal cual).
function armarZip(archivos) {
  const locales = [], centrales = [];
  let off = 0;
  for (const a of archivos) {
    const nombre = Buffer.from(a.nombre, 'utf8');
    const datos = Buffer.from(a.datos);
    const comp = a.guardado ? datos : zlib.deflateRawSync(datos);
    const metodo = a.guardado ? 0 : 8;
    const [y, mo, d] = a.fecha || [2026, 12, 18];
    const dia = ((y - 1980) << 9) | (mo << 5) | d, hora = (10 << 11);
    const h = Buffer.alloc(30);
    h.writeUInt32LE(0x04034b50, 0); h.writeUInt16LE(20, 4); h.writeUInt16LE(0x800, 6); h.writeUInt16LE(metodo, 8);
    h.writeUInt16LE(hora, 10); h.writeUInt16LE(dia, 12); h.writeUInt32LE(comp.length, 18); h.writeUInt32LE(datos.length, 22);
    h.writeUInt16LE(nombre.length, 26);
    locales.push(h, nombre, comp);
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6); c.writeUInt16LE(0x800, 8); c.writeUInt16LE(metodo, 10);
    c.writeUInt16LE(hora, 12); c.writeUInt16LE(dia, 14); c.writeUInt32LE(comp.length, 20); c.writeUInt32LE(datos.length, 24);
    c.writeUInt16LE(nombre.length, 28); c.writeUInt32LE(off, 42);
    centrales.push(c, nombre);
    off += 30 + nombre.length + comp.length;
  }
  const cd = Buffer.concat(centrales);
  const e = Buffer.alloc(22);
  e.writeUInt32LE(0x06054b50, 0); e.writeUInt16LE(archivos.length, 8); e.writeUInt16LE(archivos.length, 10);
  e.writeUInt32LE(cd.length, 12); e.writeUInt32LE(off, 16);
  return Buffer.concat([...locales, cd, e]);
}
const resp = (cuerpo, { status = 200, headers = {} } = {}) => new Response(cuerpo, { status, headers });

console.log('═══ zip ═══');
{
  const z = armarZip([
    { nombre: 'Listas de precios/', datos: '' , guardado: true },
    { nombre: 'Listas de precios/Lista Completa Filtros y Accesorios.xls', datos: 'FILTROS'.repeat(500) },
    { nombre: 'Listas de precios/Lista Completa Lubricantes.xls', datos: 'otra' },
    { nombre: 'Listas de precios/Leeme.txt', datos: 'hola', guardado: true },
  ]);
  const e = L.leerZip(z);
  eq(e.map(x => x.base), ['', 'Lista Completa Filtros y Accesorios.xls', 'Lista Completa Lubricantes.xls', 'Leeme.txt'], 'lee los nombres');
  const f = L.elegirArchivo(e, L.ARCHIVOS.filtros);
  eq(f && f.datos().toString(), 'FILTROS'.repeat(500), 'saca el archivo de filtros (comprimido)');
  eq(e[3].datos().toString(), 'hola', 'y uno guardado sin comprimir');
  let fallo = null; try { L.leerZip(Buffer.from('no es un zip')); } catch (err) { fallo = err.message; }
  ok(/incompleto/.test(fallo || ''), 'un archivo que no es zip da un error claro', fallo);

  const m = L.leerZip(armarZip([
    { nombre: 'Oferta Movimiento Mobil - Noviembre 2026.xls', datos: 'nov', fecha: [2026, 11, 20] },
    { nombre: 'Oferta Movimiento Mobil - Diciembre 2026.xls', datos: 'dic', fecha: [2026, 12, 18] },
    { nombre: 'Promo Mobil Delvac.pdf', datos: 'x' },
  ]));
  eq(L.elegirArchivo(m, L.ARCHIVOS.aceites).datos().toString(), 'dic', 'si hay dos ofertas Mobil, toma la más nueva');
  eq(L.elegirArchivo(m, L.ARCHIVOS.kits), null, 'si falta el archivo, no inventa');
}

console.log('═══ tabla de Wega ═══');
{
  const t = L.leerTablaWega(fs.readFileSync(path.join(aqui, 'wega-gol.html'), 'utf8'));
  eq(t.marca, 'VOLKSWAGEN', 'marca');
  eq(t.filas.length, 3, 'tres versiones');
  eq([t.filas[0].modelo, t.filas[0].motor, t.filas[0].anio, t.filas[0].aire, t.filas[0].aceite, t.filas[0].habitaculo], ['Gol', '1,0', '1998 ->', ['WR-201'], ['WO-340'], []], 'primera fila (casilla vacía = sin código)');
  const tr = t.filas[2];
  eq([tr.motor, tr.anio, tr.aire, tr.kits], ['Trend - 1,6 101cv', '2016 ->', ['FAP-2219', 'FAP-2219R'], ['WKL-2009']], 'Gol Trend con su kit y los dos filtros de aire');
  eq(L.leerTablaWega('<html>sin tabla</html>').filas, [], 'página sin tabla: ninguna fila');
}

// Web de Wega falsa: 2 tipos × marcas × modelos; cada modelo devuelve la tabla del Gol.
const tabla = fs.readFileSync(path.join(aqui, 'wega-gol.html'), 'utf8');
function wegaFalsa({ modelosPorMarca = 60, fallar = () => false } = {}) {
  const pedidos = [];
  let elegido = null;
  const f = async (url, op = {}) => {
    const u = new URL(url);
    pedidos.push(`${op.method || 'GET'} ${u.pathname}`);
    const cuerpo = new URLSearchParams(op.body || '');
    if (u.pathname === '/catalogo' && (op.method || 'GET') === 'GET') {
      const h = { 'set-cookie': 'PHPSESSID=abc; path=/' };
      if (!elegido) return resp('<html>catálogo</html>', { headers: h });
      if (fallar(elegido)) return resp('error', { status: 500 });
      return resp(tabla, { headers: h });
    }
    if (u.pathname === '/catalogo' && op.method === 'POST') {
      if (!/PHPSESSID=abc/.test(op.headers.Cookie || '')) f.sinGalleta++;
      elegido = cuerpo.get('filtros_front_filter[modelo]');
      return resp('', { status: 302, headers: { location: '/catalogo' } });
    }
    if (u.pathname === '/catalogo/marcas/ajax/listar/productos') return resp(JSON.stringify([{ id: 10, label: 'VOLKSWAGEN' }, { id: 11, label: 'FIAT' }]));
    if (u.pathname === '/catalogo/modelos/ajax/listar/productos') {
      const m = cuerpo.get('id');
      return resp(JSON.stringify(Array.from({ length: modelosPorMarca }, (_, i) => ({ id: `${cuerpo.get('tv')}-${m}-${i}`, label: `Modelo ${i}` }))));
    }
    return resp('no', { status: 404 });
  };
  f.sinGalleta = 0;
  return { f, pedidos };
}

console.log('═══ recorrer Wega ═══');
{
  const w = wegaFalsa();
  const l = L.crearListas({ dir: tmp(), fetchImpl: w.f, dormir: async () => {}, pausaWega: 0 });
  await l.recorrerWega('prueba');
  const e = l.verEstado().wega;
  eq([e.estado, e.total, e.modelos, e.filas, e.cantidadFallas], ['listo', 240, 240, 720, 0], '2 tipos × 2 marcas × 60 modelos, 3 versiones cada uno');
  eq(w.f.sinGalleta, 0, 'cada pedido de tabla lleva la galleta de sesión de Wega');
  const r = l.wega();
  eq([r.modelos[0].tipo, r.modelos[0].marca, r.modelos[0].modelo, r.modelos[0].filas.length], ['Auto', 'VOLKSWAGEN', 'Modelo 0', 3], 'guarda tipo, marca, modelo y versiones');

  const w2 = wegaFalsa({ fallar: (m) => /-7$/.test(m) });
  const l2 = L.crearListas({ dir: tmp(), fetchImpl: w2.f, dormir: async () => {}, pausaWega: 0 });
  await l2.recorrerWega('prueba');
  const e2 = l2.verEstado().wega;
  eq([e2.estado, e2.cantidadFallas, e2.modelos], ['listo', 4, 236], 'unos pocos modelos que fallan (después de 3 intentos) se anotan y el resto sigue');

  const w3 = wegaFalsa({ fallar: () => true });
  const l3 = L.crearListas({ dir: tmp(), fetchImpl: w3.f, dormir: async () => {}, pausaWega: 0 });
  await l3.recorrerWega('prueba');
  const e3 = l3.verEstado().wega;
  ok(e3.estado === 'error' && /fallaron/.test(e3.error) && l3.wega() === null, 'si falla casi todo, NO se guarda una recorrida a medias', e3);

  const w4 = wegaFalsa({ modelosPorMarca: 5 });
  const l4 = L.crearListas({ dir: tmp(), fetchImpl: w4.f, dormir: async () => {}, pausaWega: 0 });
  await l4.recorrerWega('prueba');
  ok(l4.verEstado().wega.estado === 'error' && /sólo 20 modelos/.test(l4.verEstado().wega.error), 'si la web devuelve muy pocos modelos, se frena', l4.verEstado().wega);
}

console.log('═══ Dropbox ═══');
{
  const zips = {
    filtros: armarZip([{ nombre: 'Lista Completa Filtros y Accesorios.xls', datos: 'F' }]),
    kits: armarZip([{ nombre: 'OFERTAS Wega y WhatsApp Wega.xls', datos: 'K' }]),
    aceites: armarZip([{ nombre: 'Oferta Movimiento Mobil - Diciembre 2026.xls', datos: 'A' }]),
  };
  const carpetas = { filtros: 'https://dbx.test/f', kits: 'https://dbx.test/k', aceites: 'https://dbx.test/a' };
  const f = async (url) => {
    const k = Object.keys(carpetas).find(c => carpetas[c] === url);
    if (k === 'kits' && f.kitsMal) return resp('no', { status: 500 });
    return resp(zips[k]);
  };
  const dir = tmp();
  const l = L.crearListas({ dir, fetchImpl: f, carpetas });
  await l.revisarDropbox('prueba');
  const d = l.verEstado().dropbox;
  eq([d.estado, d.archivos.map(a => a.nombre), d.error], ['listo', ['Lista Completa Filtros y Accesorios.xls', 'OFERTAS Wega y WhatsApp Wega.xls', 'Oferta Movimiento Mobil - Diciembre 2026.xls'], null], 'baja los tres archivos');
  eq(['filtros', 'kits', 'aceites', 'otro'].map(c => l.archivo(c) && l.archivo(c).toString()), ['F', 'K', 'A', null], 'y los entrega tal cual');
  f.kitsMal = true;
  await l.revisarDropbox('prueba');
  const d2 = l.verEstado().dropbox;
  ok(d2.estado === 'listo' && /kits: Dropbox respondió 500/.test(d2.error) && d2.archivos.length === 2, 'si una carpeta falla, las otras igual se bajan y queda anotado', d2);
  eq(l.archivo('kits'), null, 'y el archivo de kits de la vez anterior no queda dando vueltas');
  const l2 = L.crearListas({ dir, fetchImpl: f, carpetas });
  eq(l2.verEstado().dropbox.archivos.length, 2, 'el estado sobrevive a un reinicio del servidor');
}

console.log('═══ el día 10 ═══');
{
  const dir = tmp();
  let t = Date.parse('2027-01-09T15:00:00Z');   // 9 de enero, 12 del mediodía en Argentina
  const l = L.crearListas({ dir, fetchImpl: async () => resp('no', { status: 500 }), ahora: () => t });
  eq(l.tocaSola(), false, 'el 9 no toca');
  t = Date.parse('2027-01-10T08:00:00Z');       // 10 de enero, 5 de la mañana
  eq(l.tocaSola(), false, 'el 10 antes de las 6 no toca');
  t = Date.parse('2027-01-10T09:30:00Z');       // 6:30
  eq(l.tocaSola(), { dropbox: true, wega: true }, 'el 10 a la mañana toca todo');
  await l.revisarDropbox('auto');
  eq(l.tocaSola().dropbox, false, 'si falló, no reintenta enseguida');
  t += 7 * 3600000;
  eq(l.tocaSola().dropbox, true, 'reintenta a las 6 horas');
  t = Date.parse('2027-01-03T03:00:00Z') + 31 * 86400000;   // 3 de febrero
  eq(l.tocaSola(), false, 'en febrero espera al 10');
}

console.log('═══ rutas ═══');
{
  process.env.ARCA_ENV = 'homologacion'; process.env.ENTITY1_CERT = 'eA=='; process.env.ENTITY1_KEY = 'eA==';
  process.env.ARCA_API_KEY = 'clave-de-prueba';
  process.env.LISTAS_AUTO = '0';
  process.env.LISTAS_DIR = tmp();
  process.env.RESENA_ARCHIVO = path.join(tmp(), 't.json');
  const S = require(path.join(aqui, '..', 'server.js'));
  const srv = S.app.listen(0); const base = 'http://127.0.0.1:' + srv.address().port;
  const K = { 'x-api-key': 'clave-de-prueba' };
  eq((await fetch(base + '/api/listas/estado')).status, 401, 'el estado pide sesión');
  eq((await fetch(base + '/api/listas/revisar', { method: 'POST' })).status, 401, 'buscar pide sesión');
  eq((await fetch(base + '/api/listas/archivo/filtros')).status, 401, 'los archivos piden sesión');
  const e = await (await fetch(base + '/api/listas/estado', { headers: K })).json();
  eq([e.success, e.estado.dropbox.estado, e.estado.wega.estado], [true, 'nunca', 'nunca'], 'recién arrancado: nunca se buscó');
  const a = await fetch(base + '/api/listas/archivo/filtros', { headers: K });
  eq(a.status, 404, 'sin archivo todavía: 404 con explicación');
  const a2 = await fetch(base + '/api/listas/archivo/..%2F..%2Fetc%2Fpasswd', { headers: K });
  eq(a2.status, 404, 'no se puede pedir cualquier archivo');
  eq((await fetch(base + '/api/listas/wega', { headers: K })).status, 404, 'sin recorrida de Wega: 404');
  const h = await (await fetch(base + '/api/health')).json();
  ok(/^v19/.test(h.version), 'la facturación sigue respondiendo (health v19)', h);
  srv.close();
}
console.log(`\n══════ LISTAS: ${pasadas} pasadas, ${falladas} falladas ══════`);
process.exit(falladas ? 1 : 0);
