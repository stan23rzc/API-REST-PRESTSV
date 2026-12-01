-- Esquema PrestSV (equivale al schema.gql de Data Connect). Se ejecuta solo la primera vez.

CREATE TABLE users (
  id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  uid                     text NOT NULL UNIQUE,            -- uid de Firebase Auth
  nombre                  text NOT NULL,
  email                   text NOT NULL,
  rol                     text NOT NULL DEFAULT 'ADMIN',
  preferencia_tema        boolean NOT NULL DEFAULT false,
  notificaciones_activas  boolean NOT NULL DEFAULT true,
  created_at              timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE clientes (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id         uuid NOT NULL REFERENCES users(id),
  nombre_completo  text NOT NULL,
  dui              text NOT NULL,
  telefono         text NOT NULL,
  direccion        text,
  estado_general   text NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_clientes_admin ON clientes(admin_id);

CREATE TABLE prestamos (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id           uuid NOT NULL REFERENCES users(id),
  cliente_id         uuid NOT NULL REFERENCES clientes(id),
  monto_prestado     numeric(12,2) NOT NULL CHECK (monto_prestado > 0),
  tasa_interes       numeric(6,2)  NOT NULL CHECK (tasa_interes >= 0),
  monto_total        numeric(12,2) NOT NULL CHECK (monto_total > 0),
  saldo_pendiente    numeric(12,2) NOT NULL CHECK (saldo_pendiente >= 0),
  plazo_meses        integer       NOT NULL CHECK (plazo_meses > 0),
  fecha_inicio       timestamptz   NOT NULL,
  dia_pago_mensual   integer       NOT NULL CHECK (dia_pago_mensual BETWEEN 1 AND 31),
  estado             text          NOT NULL,
  cuotas_pagadas     integer       NOT NULL DEFAULT 0 CHECK (cuotas_pagadas >= 0),
  cargo_mora_fijo    numeric(12,2) NOT NULL DEFAULT 0,
  created_at         timestamptz   NOT NULL DEFAULT now(),
  updated_at         timestamptz   NOT NULL DEFAULT now()
);
CREATE INDEX idx_prestamos_admin   ON prestamos(admin_id);
CREATE INDEX idx_prestamos_cliente ON prestamos(cliente_id);

CREATE TABLE pagos (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id           uuid NOT NULL REFERENCES users(id),
  prestamo_id        uuid NOT NULL REFERENCES prestamos(id),
  cliente_id         uuid NOT NULL REFERENCES clientes(id),
  monto_pagado       numeric(12,2) NOT NULL CHECK (monto_pagado > 0),
  cargo_mora_pagado  numeric(12,2) NOT NULL DEFAULT 0,
  tipo_pago          text          NOT NULL,
  fecha_pago         timestamptz   NOT NULL,
  created_at         timestamptz   NOT NULL DEFAULT now()
);
CREATE INDEX idx_pagos_prestamo ON pagos(prestamo_id);
CREATE INDEX idx_pagos_admin    ON pagos(admin_id);

CREATE TABLE auditoria (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id      uuid NOT NULL REFERENCES users(id),
  prestamo_id   uuid NOT NULL REFERENCES prestamos(id),
  fecha_cambio  timestamptz NOT NULL DEFAULT now(),
  descripcion   text NOT NULL
);
