# credential-store Specification

## Purpose
Define la persistencia local de credenciales, claves privadas y contadores, con garantías de integridad, permisos y operaciones de inspección.

## Requirements

### Requirement: Ubicación y permisos

La base MUST residir en `$XDG_DATA_HOME/immurok-passkey/credentials.db` o `~/.local/share/immurok-passkey/credentials.db`, con override `IMMUROK_PASSKEY_DATA_DIR`. El directorio MUST crearse con modo `0700` y el fichero con `0600`.

#### Scenario: Primer arranque

- **WHEN** no existe el directorio de datos
- **THEN** el host lo crea con `0700` y la base con `0600`

#### Scenario: Permisos existentes incorrectos

- **WHEN** la base existe con permisos más amplios
- **THEN** el host corrige el modo a `0600` antes de operar

### Requirement: Esquema e integridad

La tabla `credentials` MUST contener `credential_id BLOB PRIMARY KEY`, `rp_id`, `rp_name`, `user_id`, `user_name`, `private_key_der`, `sign_count` (default 0), `created_at` y `last_used_at`, con índice por `rp_id`. La inserción de un `credential_id` duplicado MUST fallar sin sobrescribir la fila existente.

#### Scenario: Duplicado

- **WHEN** se intenta insertar dos veces el mismo `credential_id`
- **THEN** la segunda inserción devuelve error y la fila original permanece intacta

#### Scenario: Índice presente

- **WHEN** se inspecciona la base recién creada
- **THEN** existe `idx_credentials_rp_id`

### Requirement: Incremento atómico del contador

El host MUST incrementar `sign_count` y actualizar `last_used_at` en una sola transacción, leyendo el nuevo valor con `UPDATE … RETURNING`. Dos autenticaciones concurrentes MUST NOT reutilizar el mismo contador.

#### Scenario: Incrementos sucesivos

- **WHEN** se ejecutan dos incrementos consecutivos
- **THEN** los valores devueltos son correlativos y nunca repetidos

#### Scenario: Transacción fallida

- **WHEN** la actualización no puede confirmarse
- **THEN** no se modifica ni el contador ni `last_used_at`

### Requirement: Listado y revocación

La CLI SHALL listar `rp_id`, `user_name`, `sign_count` y `last_used_at` con un prefijo hex del `credential_id`. `revoke` MUST borrar exactamente una credencial cuando el prefijo hex case-insensitive identifica una sola fila, y MUST fallar sin borrar cuando es ambiguo o inexistente.

#### Scenario: Prefijo único

- **WHEN** el prefijo hex coincide con una sola credencial
- **THEN** se elimina esa fila y se informa al usuario

#### Scenario: Prefijo ambiguo

- **WHEN** el prefijo coincide con dos credenciales
- **THEN** no se borra ninguna y se devuelve un error que pide más caracteres

### Requirement: Fallos de almacenamiento

El host MUST propagar los errores de SQLite como `STORAGE_ERROR` y MUST NOT continuar con una credencial parcialmente escrita.

#### Scenario: Base corrupta

- **WHEN** SQLite devuelve un error de corrupción al abrir
- **THEN** el host responde `STORAGE_ERROR` y no intenta recrear la base silenciosamente
