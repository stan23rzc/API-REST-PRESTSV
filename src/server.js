import express from 'express';
import helmet from 'helmet';
import { rateLimit } from 'express-rate-limit';
import pg from 'pg';
import { z } from 'zod';
import { initializeApp, cert } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';

// ───────────── Base de datos ─────────────
// numeric -> number, bigint -> number (por defecto pg los devuelve como texto)
pg.types.setTypeParser(1700, (v) => (v === null ? null : parseFloat(v)));
pg.types.setTypeParser(20, (v) => (v === null ? null : parseInt(v, 10)));

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 10 });

// ───────────── Firebase Auth (solo para verificar tokens) ─────────────
initializeApp({ credential: cert(process.env.FIREBASE_KEY_PATH) });

// ───────────── Utilidades ─────────────
class HttpError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

const camel = (s) => s.replace(/_([a-z])/g, (_, c) => c.toUpperCase());
const mapRow = (row) => Object.fromEntries(Object.entries(row).map(([k, v]) => [camel(k), v]));

async function withTx(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

// ───────────── Validación de datos de entrada ─────────────
const uuid = z.string().uuid();

const clienteSchema = z.object({
  nombreCompleto: z.string().trim().min(1).max(150),
  dui: z.string().trim().min(1).max(20),
  telefono: z.string().trim().min(1).max(30),
  direccion: z.string().trim().max(250).nullish(),
  estadoGeneral: z.string().trim().min(1).max(30)
});

const prestamoSchema = z.object({
  clienteId: uuid,
  montoPrestado: z.number().positive().max(1e9),
  tasaInteres: z.number().min(0).max(1000),
  montoTotal: z.number().positive().max(1e9),
  saldoPendiente: z.number().min(0).max(1e9),
  plazoMeses: z.number().int().positive().max(600),
  fechaInicio: z.coerce.date(),
  diaPagoMensual: z.number().int().min(1).max(31),
  estado: z.string().trim().min(1).max(30),
  cuotasPagadas: z.number().int().min(0).default(0),
  cargoMoraFijo: z.number().min(0).default(0)
});

const pagoSchema = z.object({
  prestamoId: uuid,
  montoPagado: z.number().positive().max(1e9),
  cargoMoraPagado: z.number().min(0).default(0),
  tipoPago: z.string().trim().min(1).max(120),
  fechaPago: z.coerce.date(),
  // Estado en que queda el préstamo después de este pago
  nuevoSaldo: z.number().min(0).max(1e9),
  nuevasCuotasPagadas: z.number().int().min(0),
  nuevoEstado: z.string().trim().min(1).max(30)
});

// ───────────── Autenticación ─────────────
async function auth(req, _res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) throw new HttpError(401, 'TOKEN_REQUERIDO');
  try {
    const decoded = await getAuth().verifyIdToken(token);
    req.firebaseUid = decoded.uid;
    req.firebaseEmail = decoded.email ?? null;
  } catch {
    throw new HttpError(401, 'TOKEN_INVALIDO');
  }
  next();
}

// El administrador SIEMPRE sale del token, nunca de un dato enviado por la app.
async function cargarUsuario(req, _res, next) {
  const { rows } = await pool.query(
    `SELECT id, uid, nombre, email, rol, preferencia_tema, notificaciones_activas
       FROM users WHERE uid = $1`,
    [req.firebaseUid]
  );
  if (!rows[0]) throw new HttpError(403, 'USUARIO_NO_REGISTRADO');
  req.user = rows[0];
  next();
}

// ───────────── App ─────────────
const app = express();
app.set('trust proxy', 1); // detrás de Caddy
app.disable('x-powered-by');
app.use(helmet());
app.use(express.json({ limit: '100kb' }));
app.use(rateLimit({ windowMs: 60_000, limit: 300, standardHeaders: true, legacyHeaders: false }));

app.get('/health', async (_req, res) => {
  await pool.query('SELECT 1');
  res.json({ status: 'ok', hora: new Date().toISOString() });
});

const api = express.Router();

// --- Registro (requiere token, pero el usuario aún no existe en la base) ---
api.post('/auth/registro', auth, async (req, res) => {
  const { nombre } = z.object({ nombre: z.string().trim().min(1).max(100) }).parse(req.body);
  if (!req.firebaseEmail) throw new HttpError(400, 'EMAIL_REQUERIDO');
  const { rows } = await pool.query(
    `INSERT INTO users (uid, nombre, email, rol)
          VALUES ($1, $2, $3, 'ADMIN')
     ON CONFLICT (uid) DO UPDATE SET uid = EXCLUDED.uid
       RETURNING id, uid, nombre, email, rol, preferencia_tema, notificaciones_activas`,
    [req.firebaseUid, nombre, req.firebaseEmail]
  );
  res.json(mapRow(rows[0]));
});

// Todo lo que sigue exige token válido + usuario registrado
api.use(auth, cargarUsuario);

// --- Perfil ---
api.get('/me', (req, res) => res.json(mapRow(req.user)));

api.patch('/me', async (req, res) => {
  const b = z
    .object({
      nombre: z.string().trim().min(1).max(100).optional(),
      preferenciaTema: z.boolean().optional(),
      notificacionesActivas: z.boolean().optional()
    })
    .parse(req.body);
  const { rows } = await pool.query(
    `UPDATE users
        SET nombre = COALESCE($2, nombre),
            preferencia_tema = COALESCE($3, preferencia_tema),
            notificaciones_activas = COALESCE($4, notificaciones_activas)
      WHERE id = $1
  RETURNING id, uid, nombre, email, rol, preferencia_tema, notificaciones_activas`,
    [req.user.id, b.nombre ?? null, b.preferenciaTema ?? null, b.notificacionesActivas ?? null]
  );
  res.json(mapRow(rows[0]));
});

// --- Clientes ---
const COLS_CLIENTE = 'id, nombre_completo, dui, telefono, direccion, estado_general';

api.get('/clientes', async (req, res) => {
  const { rows } = await pool.query(
    `SELECT ${COLS_CLIENTE} FROM clientes WHERE admin_id = $1 ORDER BY nombre_completo`,
    [req.user.id]
  );
  res.json(rows.map(mapRow));
});

api.get('/clientes/:id', async (req, res) => {
  const id = uuid.parse(req.params.id);
  const { rows } = await pool.query(
    `SELECT ${COLS_CLIENTE} FROM clientes WHERE id = $1 AND admin_id = $2`,
    [id, req.user.id]
  );
  if (!rows[0]) throw new HttpError(404, 'NO_ENCONTRADO');
  res.json(mapRow(rows[0]));
});

// PUT = crear o actualizar con el id que genera la app (reintentos seguros, sin duplicados)
api.put('/clientes/:id', async (req, res) => {
  const id = uuid.parse(req.params.id);
  const b = clienteSchema.parse(req.body);
  const { rows } = await pool.query(
    `INSERT INTO clientes (id, admin_id, nombre_completo, dui, telefono, direccion, estado_general)
          VALUES ($1, $2, $3, $4, $5, $6, $7)
     ON CONFLICT (id) DO UPDATE
             SET nombre_completo = EXCLUDED.nombre_completo,
                 dui = EXCLUDED.dui,
                 telefono = EXCLUDED.telefono,
                 direccion = EXCLUDED.direccion,
                 estado_general = EXCLUDED.estado_general,
                 updated_at = now()
           WHERE clientes.admin_id = EXCLUDED.admin_id
       RETURNING ${COLS_CLIENTE}`,
    [id, req.user.id, b.nombreCompleto, b.dui, b.telefono, b.direccion ?? null, b.estadoGeneral]
  );
  if (!rows[0]) throw new HttpError(404, 'NO_ENCONTRADO');
  res.json(mapRow(rows[0]));
});

// --- Préstamos ---
const SELECT_PRESTAMO = `
  SELECT p.id, p.monto_prestado, p.tasa_interes, p.monto_total, p.saldo_pendiente,
         p.plazo_meses, p.fecha_inicio, p.dia_pago_mensual, p.estado,
         p.cuotas_pagadas, p.cargo_mora_fijo,
         json_build_object('id', c.id, 'nombreCompleto', c.nombre_completo,
                           'dui', c.dui, 'telefono', c.telefono) AS cliente
    FROM prestamos p
    JOIN clientes c ON c.id = p.cliente_id`;

api.get('/prestamos', async (req, res) => {
  const { rows } = await pool.query(
    `${SELECT_PRESTAMO} WHERE p.admin_id = $1 ORDER BY p.fecha_inicio DESC`,
    [req.user.id]
  );
  res.json(rows.map(mapRow));
});

api.get('/clientes/:id/prestamos', async (req, res) => {
  const id = uuid.parse(req.params.id);
  const { rows } = await pool.query(
    `${SELECT_PRESTAMO} WHERE p.admin_id = $1 AND p.cliente_id = $2 ORDER BY p.fecha_inicio DESC`,
    [req.user.id, id]
  );
  res.json(rows.map(mapRow));
});

// Crear con id de la app. Si el id ya existe (reintento) devuelve el existente.
api.put('/prestamos/:id', async (req, res) => {
  const id = uuid.parse(req.params.id);
  const b = prestamoSchema.parse(req.body);

  await pool.query(
    `INSERT INTO prestamos (id, admin_id, cliente_id, monto_prestado, tasa_interes, monto_total,
                            saldo_pendiente, plazo_meses, fecha_inicio, dia_pago_mensual, estado,
                            cuotas_pagadas, cargo_mora_fijo)
     SELECT $1, $2, c.id, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13
       FROM clientes c
      WHERE c.id = $3 AND c.admin_id = $2
     ON CONFLICT (id) DO NOTHING`,
    [
      id, req.user.id, b.clienteId, b.montoPrestado, b.tasaInteres, b.montoTotal,
      b.saldoPendiente, b.plazoMeses, b.fechaInicio, b.diaPagoMensual, b.estado,
      b.cuotasPagadas, b.cargoMoraFijo
    ]
  );

  const { rows } = await pool.query(`${SELECT_PRESTAMO} WHERE p.id = $1 AND p.admin_id = $2`, [
    id,
    req.user.id
  ]);
  if (!rows[0]) throw new HttpError(400, 'CLIENTE_INVALIDO');
  res.json(mapRow(rows[0]));
});

// Cambiar estado (p. ej. marcar en mora). Opcionalmente actualiza el estado del cliente.
api.patch('/prestamos/:id', async (req, res) => {
  const id = uuid.parse(req.params.id);
  const b = z
    .object({
      estado: z.string().trim().min(1).max(30),
      estadoCliente: z.string().trim().min(1).max(30).optional()
    })
    .parse(req.body);

  await withTx(async (db) => {
    const up = await db.query(
      `UPDATE prestamos SET estado = $3, updated_at = now()
        WHERE id = $1 AND admin_id = $2
    RETURNING cliente_id`,
      [id, req.user.id, b.estado]
    );
    if (!up.rows[0]) throw new HttpError(404, 'NO_ENCONTRADO');
    if (b.estadoCliente) {
      await db.query(
        `UPDATE clientes SET estado_general = $3, updated_at = now()
          WHERE id = $1 AND admin_id = $2`,
        [up.rows[0].cliente_id, req.user.id, b.estadoCliente]
      );
    }
  });
  res.json({ id, estado: b.estado });
});

// --- Pagos ---
api.get('/prestamos/:id/pagos', async (req, res) => {
  const id = uuid.parse(req.params.id);
  const { rows } = await pool.query(
    `SELECT id, monto_pagado, cargo_mora_pagado, tipo_pago, fecha_pago
       FROM pagos
      WHERE prestamo_id = $1 AND admin_id = $2
      ORDER BY fecha_pago`,
    [id, req.user.id]
  );
  res.json(rows.map(mapRow));
});

// Registrar pago + actualizar saldo del préstamo en UNA transacción.
// Idempotente: reenviar el mismo id no duplica el pago ni mueve el saldo.
api.put('/pagos/:id', async (req, res) => {
  const id = uuid.parse(req.params.id);
  const b = pagoSchema.parse(req.body);

  const creado = await withTx(async (db) => {
    const pr = await db.query(
      `SELECT cliente_id FROM prestamos WHERE id = $1 AND admin_id = $2 FOR UPDATE`,
      [b.prestamoId, req.user.id]
    );
    if (!pr.rows[0]) throw new HttpError(404, 'PRESTAMO_NO_ENCONTRADO');

    const ins = await db.query(
      `INSERT INTO pagos (id, admin_id, prestamo_id, cliente_id, monto_pagado,
                          cargo_mora_pagado, tipo_pago, fecha_pago)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
       ON CONFLICT (id) DO NOTHING
         RETURNING id`,
      [id, req.user.id, b.prestamoId, pr.rows[0].cliente_id, b.montoPagado,
       b.cargoMoraPagado, b.tipoPago, b.fechaPago]
    );
    if (ins.rowCount === 0) return false; // ya estaba registrado

    // Solo se aplica el saldo si no existe un pago más reciente (evita pisar datos si llegan desordenados)
    await db.query(
      `UPDATE prestamos
          SET saldo_pendiente = $2, cuotas_pagadas = $3, estado = $4, updated_at = now()
        WHERE id = $1
          AND NOT EXISTS (SELECT 1 FROM pagos
                           WHERE prestamo_id = $1 AND fecha_pago > $5 AND id <> $6)`,
      [b.prestamoId, b.nuevoSaldo, b.nuevasCuotasPagadas, b.nuevoEstado, b.fechaPago, id]
    );
    await db.query(
      `INSERT INTO auditoria (admin_id, prestamo_id, descripcion) VALUES ($1, $2, $3)`,
      [req.user.id, b.prestamoId, `Pago registrado: ${b.tipoPago} por $${b.montoPagado}`]
    );
    return true;
  });

  res.status(creado ? 201 : 200).json({ id, creado });
});

app.use('/api/v1', api);

app.use((_req, res) => res.status(404).json({ error: 'RUTA_NO_ENCONTRADA' }));

// ───────────── Manejo de errores ─────────────
// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  if (err instanceof HttpError) return res.status(err.status).json({ error: err.code });
  if (err instanceof z.ZodError) {
    return res.status(400).json({ error: 'DATOS_INVALIDOS', detalle: err.issues });
  }
  if (err?.type === 'entity.parse.failed') return res.status(400).json({ error: 'JSON_INVALIDO' });
  console.error(err);
  res.status(500).json({ error: 'ERROR_INTERNO' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`PrestSV API escuchando en el puerto ${PORT}`));
