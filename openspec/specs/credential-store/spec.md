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

### Requirement: Tipos de credencial y metadatos
La estructura `StoredCredential` MUST incluir `discoverable: bool` y `user_display_name: String`. La estructura `NewCredential` MUST aceptar estos campos. La estructura `DiscoverableEntry` MUST contener `credential_id`, `rp_id`, `user_name`, `user_display_name`, `last_used_at` y `created_at`.

#### Scenario: Credencial descubrible
- **WHEN** se inserta una `NewCredential` con `discoverable: true`
- **THEN** la fila persiste con `discoverable=1` y los campos de metadatos completos

### Requirement: API de almacenamiento cifrado
La API `CredentialStore` MUST incluir `open_encrypted(path, pin)` que deriva la clave maestra vía Argon2id y valida contra un canario. MUST tener `migrate_to_encrypted(pin)` (idempotente) y `rotate_pin(old_pin, new_pin, params)` (atómico).

#### Scenario: Apertura con PIN
- **WHEN** `open_encrypted` se llama con PIN incorrecto
- **THEN** devuelve `Err(Error::InvalidPin)` sin exponer credenciales

#### Scenario: Migración idempotente
- **WHEN** `migrate_to_encrypted` se llama en BD ya v2
- **THEN** devuelve `MigrationReport` con `already_v2: true` y `migrated: 0`

### Requirement: Esquema de migración SQL
La migración de v1 a v2 MUST añadir `encrypted_blob BLOB` y `discoverable INTEGER` a la tabla `credentials`. La tabla `storage_config` MUST registrar `schema_version=2`, `kdf_salt` y el `canary` cifrado.

#### Scenario: Migración completa
- **WHEN** BD en v1 con `private_key_der` en claro
- **THEN** se cifra `private_key_der` a `encrypted_blob` y se actualiza `schema_version=2`

### Requirement: Listado y recuperación
`list_discoverable` MUST devolver `DiscoverableEntry` ordenadas por `last_used_at` descendente. `find_discoverable_by_id` MUST recuperar la `StoredCredential` descifrada.

#### Scenario: Listado correcto
- **WHEN** `list_discoverable` se llama para un `rp_id` con 3 credenciales
- **THEN** devuelve 3 `DiscoverableEntry` ordenadas por `last_used_at` desc

#### Scenario: Recuperación por ID
- **WHEN** `find_discoverable_by_id` se llama con `credential_id`
- **THEN** devuelve `StoredCredential` con `private_key_der` descifrado

### Requirement: Rotación de PIN atómica
`rotate_pin` MUST realizar la re-cifrado del canario y de TODAS las `encrypted_blob` en una única transacción `IMMEDIATE`. Si el commit falla, la transacción revierte y nada cambia. El salt de `storage_config` NO DEBE cambiar.

#### Scenario: Rotación exitosa
- **WHEN** `rotate_pin` se ejecuta con PIN viejo/nuevo y commit SQL OK
- **THEN** el canario y todas las blobs se re-cifran y el nuevo PIN es funcional

#### Scenario: Rotación fallida
- **WHEN** `rotate_pin` falla en la persistencia
- **THEN** devuelve `Err(Error::StorageError)` y la transacción revierte, manteniendo el estado anterior

### Requirement: Compatibilidad Fase 1
Las funciones existentes (`find_unique_for_rp`, `bump_sign_count`) MUST seguir funcionando sobre las credenciales descifradas, garantizando la compatibilidad con el comportamiento Fase 1.

#### Scenario: Compatibilidad
- **WHEN** se usan funciones antiguas de `CredentialStore`
- **THEN** operan correctamente sobre las credenciales descifradas en memoria
