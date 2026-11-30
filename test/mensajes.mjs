// Pruebas de mensajes.js (WhatsApp oficial por Bird) contra un Bird falso.
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const require = createRequire(import.meta.url);
const M = require(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'mensajes.js'));
let pasadas = 0, falladas = 0;
const ok = (c, m, x) => { if (c) { pasadas++; console.log('  ✓', m); } else { falladas++; console.log('  ✗', m, x !== undefined ? JSON.stringify(x) : ''); } };
const eq = (a, b, m) => ok(JSON.stringify(a) === JSON.stringify(b), m, { got: a, want: b });
const TALLER = '+5493515550000';

console.log('═══ configuración ═══');
{
  const c = M.crearConfig({});
  eq([c.configurado, c.faltan], [false, ['BIRD_API_KEY', 'BIRD_WA_NUMERO']], 'sin variables: apagado y dice qué falta');
  const e = M.crearConfig({ BIRD_API_KEY: 'bk_eu1_abc', BIRD_WA_NUMERO: '549 351 555-0000' });
  eq([e.configurado, e.baseUrl, e.numero], [true, 'https://eu1.platform.bird.com', TALLER], 'región deducida de la clave (eu1) y número normalizado');
  eq(M.crearConfig({ BIRD_API_KEY: 'bk_us1_abc', BIRD_WA_NUMERO: TALLER }).baseUrl, 'https://us1.platform.bird.com', 'clave us1 → host us1');
}
console.log('═══ armar el envío ═══');
{
  const p = M.armarEnvio({ to: '5493511234567', plantilla: { slug: 'service_km', idioma: 'es-AR', parametros: { nombre: 'Juan', marca: 'VW', modelo: 'Gol' }, imagenUrl: 'https://x.com/a.jpg' }, referencia: 'svc-AB123CD-77', etiquetas: [{ nombre: 'campaña', valor: 'service km' }] }, TALLER);
  eq(p.cuerpo, { to: '+5493511234567', from: TALLER, template: { slug: 'service_km', language: 'es-AR', parameters: { nombre: 'Juan', marca: 'VW', modelo: 'Gol', header_url: 'https://x.com/a.jpg' } }, reference: 'svc-AB123CD-77', tags: [{ name: 'campa_a', value: 'service_km' }] }, 'plantilla con variables, imagen de encabezado, referencia y etiqueta');
  eq(M.armarEnvio({ to: '5493511234567', plantilla: { slug: 'presupuesto', documentoUrl: 'https://x.com/p.pdf', documentoNombre: 'Presupuesto 1501.pdf' } }, TALLER).cuerpo.template.parameters, { header_url: 'https://x.com/p.pdf', header_filename: 'Presupuesto 1501.pdf' }, 'plantilla con PDF adjunto');
  eq(M.armarEnvio({ to: '5493511234567', texto: 'Hola' }, TALLER).cuerpo, { to: '+5493511234567', from: TALLER, text: { body: 'Hola' } }, 'texto libre');
  eq(M.armarEnvio({ to: '5493511234567', documento: { url: 'https://x.com/f.pdf', nombre: 'Factura.pdf', texto: 'Tu factura' } }, TALLER).cuerpo.document, { url: 'https://x.com/f.pdf', filename: 'Factura.pdf', caption: 'Tu factura' }, 'documento suelto');
  eq(M.armarEnvio({ to: '543511234567', texto: 'x' }, TALLER).error.codigo, 'telefono_invalido', 'argentino sin el 9: se rechaza antes de llamar');
  eq(M.armarEnvio({ to: '5493511234567', texto: 'x', plantilla: { slug: 'a' } }, TALLER).error.codigo, 'pedido_invalido', 'dos contenidos a la vez: rechazado');
  eq(M.armarEnvio({ to: '5493511234567', imagen: { url: 'http://x.com/a.jpg' } }, TALLER).error.codigo, 'pedido_invalido', 'imagen por http (no https): rechazada');
}
console.log('═══ errores de Bird en castellano ═══');
{
  eq(M.traducirError(422, { code: 'E15044' }).codigo, 'ventana_cerrada', 'fuera de las 24 h sin plantilla');
  eq(M.traducirError(402, {}).codigo, 'sin_saldo', 'sin saldo');
  eq(M.traducirError(422, { name: 'WhatsAppInvalidRecipient' }).codigo, 'telefono_invalido', 'teléfono inválido');
  eq(M.traducirError(401, {}).codigo, 'clave_invalida', 'clave rechazada');
  eq(M.traducirError(403, {}).codigo, 'clave_sin_permiso', 'clave válida pero sin el permiso (ej. subir archivos)');
  ok(/datos raros/.test(M.traducirError(422, { message: 'datos raros' }).error), 'un 422 desconocido muestra el detalle');
}
console.log('═══ cliente contra un Bird falso ═══');
{
  const llamadas = [];
  const fake = async (url, opt) => {
    llamadas.push({ url, method: opt.method, headers: opt.headers, body: typeof opt.body === 'string' ? JSON.parse(opt.body) : opt.body });
    const j = (status, data) => ({ ok: status < 300, status, json: async () => data });
    if (url.endsWith('/v1/whatsapp/messages') && opt.method === 'POST') { const b = JSON.parse(opt.body); return b.text ? j(422, { code: 'E15044' }) : j(202, { id: 'wam_1', status: 'accepted' }); }
    if (url.includes('/v1/whatsapp/numbers')) return j(200, { data: [{ scope: 'system', status: 'connected' }, { scope: 'workspace', status: 'connected', quality_rating: 'green', name: 'CarBoys' }] });
    if (url.includes('/v1/whatsapp/templates')) return j(200, { data: [{ slug: 'bird_otp' }, { slug: 'service_km', category: 'utility', status: 'active', available_languages: ['es-AR'] }] });
    if (url.includes('/v1/whatsapp/messages?')) return j(200, { data: [{ id: 'wam_9', direction: 'inbound', from: { phone_number: '+5493511234567', display_name: 'Juan' }, in_reply_to_message_id: 'wam_1', interactive_reply: { type: 'button', button: { text: 'Sí, quiero un turno', slug: 'turno' } }, created_at: '2026-11-27T12:00:00Z' }], next_cursor: 'c2' });
    if (url.endsWith('/v1/assets')) return j(201, { id: 'ast_1', url: 'https://us1.assets.birdusercontent.com/x/p.pdf' });
    return j(404, {});
  };
  const cli = M.crearCliente(M.crearConfig({ BIRD_API_KEY: 'bk_us1_k', BIRD_WA_NUMERO: TALLER }), fake);
  const e = await cli.enviar({ to: '5493511234567', plantilla: { slug: 'service_km', parametros: { nombre: 'Juan' } }, idempotencia: 'svc/AB123CD/77/1' });
  eq([e.success, e.id, llamadas[0].headers.Authorization, llamadas[0].headers['Idempotency-Key'], llamadas[0].body.from], [true, 'wam_1', 'Bearer bk_us1_k', 'svc/AB123CD/77/1', TALLER], 'envía la plantilla desde el número del taller, con la clave y sin duplicar');
  const t = await cli.enviar({ to: '5493511234567', texto: 'Hola' });
  eq([t.success, t.codigo], [false, 'ventana_cerrada'], 'texto libre fuera de las 24 h: explica que hace falta plantilla');
  const antes = llamadas.length; const inv = await cli.enviar({ to: '123', texto: 'x' });
  eq([inv.success, inv.codigo, llamadas.length], [false, 'telefono_invalido', antes], 'teléfono inválido: ni llama a Bird');
  const est = await cli.estado();
  eq([est.conectado, est.calidad, est.nombre], [true, 'green', 'CarBoys'], 'estado del número del taller (ignora los números de sistema de Bird)');
  eq((await cli.plantillas()).plantillas.map(p => [p.slug, p.categoria, p.idiomas]), [['service_km', 'utility', ['es-AR']]], 'plantillas propias (sin las de sistema bird_)');
  const ms = await cli.mensajes({ direccion: 'inbound', desde: '2026-11-27T00:00:00Z' });
  eq([ms.mensajes[0].boton, ms.mensajes[0].respondeA, ms.mensajes[0].de, ms.siguiente], [{ texto: 'Sí, quiero un turno', clave: 'turno' }, 'wam_1', '+5493511234567', 'c2'], 'respuestas: qué botón tocó el cliente y a qué mensaje responde');
  const up = await cli.subirArchivo({ nombre: 'Presupuesto 1501.pdf', mimetype: 'application/pdf', base64: Buffer.from('%PDF-1.4 x').toString('base64') });
  eq([up.success, up.url], [true, 'https://us1.assets.birdusercontent.com/x/p.pdf'], 'sube el PDF y devuelve la dirección pública');
  eq((await cli.subirArchivo({ nombre: 'a.exe', mimetype: 'application/x-msdownload', base64: 'AAAA' })).codigo, 'archivo_invalido', 'sólo PDF, JPG o PNG');
  const caido = M.crearCliente(M.crearConfig({ BIRD_API_KEY: 'bk_us1_k', BIRD_WA_NUMERO: TALLER }), async () => { throw new Error('ECONNRESET'); });
  eq((await caido.enviar({ to: '5493511234567', plantilla: { slug: 'a' } })).codigo, 'sin_conexion', 'Bird caído: error claro, no excepción');
}
console.log('═══ rutas ═══');
{
  process.env.ARCA_ENV = 'homologacion'; process.env.ENTITY1_CERT = 'eA=='; process.env.ENTITY1_KEY = 'eA==';
  delete process.env.BIRD_API_KEY; delete process.env.BIRD_WA_NUMERO; process.env.ARCA_API_KEY = 'clave-de-prueba';
  const S = require(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'server.js'));
  const srv = S.app.listen(0); const base = 'http://127.0.0.1:' + srv.address().port;
  const g = async (ruta, opt = {}) => { const r = await fetch(base + ruta, opt); return [r.status, await r.json()]; };
  const [s1] = await g('/api/wa/estado');
  eq(s1, 401, 'sin sesión no se puede consultar');
  const [s2, j2] = await g('/api/wa/estado', { headers: { 'x-api-key': 'clave-de-prueba' } });
  eq([s2, j2.configurado, j2.faltan], [200, false, ['BIRD_API_KEY', 'BIRD_WA_NUMERO']], 'sin clave de Bird: responde "no configurado" (la app sigue con el canal actual)');
  const [s3, j3] = await g('/api/wa/enviar', { method: 'POST', headers: { 'x-api-key': 'clave-de-prueba', 'Content-Type': 'application/json' }, body: JSON.stringify({ to: '5493511234567', texto: 'x' }) });
  eq([s3, j3.codigo], [503, 'no_configurado'], 'enviar sin configurar: 503 con explicación');
  const [s4, j4] = await g('/api/health');
  ok(s4 === 200 && /v17/.test(j4.version), 'la facturación sigue respondiendo (health v17)', j4);
  srv.close();
}
console.log(`\n══════ MENSAJES (WhatsApp oficial): ${pasadas} pasadas, ${falladas} falladas ══════`);
process.exit(falladas ? 1 : 0);
