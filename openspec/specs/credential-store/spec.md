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

La API `CredentialStore` MUST incluir `open_encrypted(path, pin)` que deriva la clave maestra vía
Argon2id y valida contra un canario. MUST tener `migrate_to_encrypted(pin)` (idempotente) y
`rotate_pin(old_pin, new_pin, params)` (atómico).

#### Scenario: Apertura con PIN

- **WHEN** `open_encrypted` se llama con PIN incorrecto
- **THEN** devuelve `Err(Error::InvalidPin)` sin exponer credenciales

#### Scenario: Migración idempotente

- **WHEN** `migrate_to_encrypted` se llama en BD ya v3
- **THEN** devuelve `MigrationReport` con `already_v3: true` y `migrated: 0`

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

### Requirement: Proveedor activo en la configuración del almacén

El almacén MUST registrar el proveedor activo en `storage_config` (clave `provider`, valores
`pin|keyring|tpm2`). Un almacén v1 (en claro) MUST considerarse proveedor `pin` sin PIN. Si la
clave falta en un almacén v2, el proveedor MUST asumirse `pin` (compatibilidad con la Fase 2).

#### Scenario: almacén de la Fase 2

- **WHEN** se abre una base v2 creada antes de este cambio
- **THEN** el proveedor reportado es `pin` y el PIN sigue siendo obligatorio

#### Scenario: proveedor desconocido

- **WHEN** `storage_config.provider` contiene un valor no soportado
- **THEN** cualquier operación que necesite la clave falla con `STORAGE_ERROR` sin descifrar nada

### Requirement: Cambio de proveedor con re-cifrado atómico

Cambiar de proveedor MUST re-cifrar el canario y todos los blobs en una única transacción, junto
con la actualización de `provider`. Si el commit falla, MUST revertirse la transacción y MUST
eliminarse el material del proveedor nuevo (compensación), de modo que el almacén siga
desbloqueándose con el proveedor anterior. El cambio MUST exigir que el almacén esté desbloqueado
con el proveedor actual antes de empezar.

#### Scenario: cambio correcto

- **WHEN** se cambia de `pin` a `keyring` con el PIN correcto
- **THEN** `provider` pasa a `keyring`, todos los blobs descifran con la clave del keyring y el
  PIN deja de ser necesario

#### Scenario: PIN actual incorrecto

- **WHEN** se intenta el cambio sin poder desbloquear el almacén actual
- **THEN** nada cambia: `provider`, canario y blobs quedan byte-idénticos

#### Scenario: fallo al persistir

- **WHEN** la escritura de los blobs falla a mitad
- **THEN** la transacción revierte, el proveedor anterior sigue vigente y no queda material
  huérfano del proveedor nuevo

### Requirement: Rotación de PIN restringida al proveedor pin

`rotate_pin` MUST fallar con `InvalidRequest` cuando el proveedor activo no sea `pin`, indicando
el proveedor real, sin tocar el almacén.

#### Scenario: rotar con keyring activo

- **WHEN** se ejecuta la rotación de PIN con proveedor `keyring`
- **THEN** se informa de que el almacén no está protegido por PIN y no se modifica nada

### Requirement: Esquema v3 con `key_epoch`

`storage_config` MUST incluir la columna `key_epoch INTEGER NOT NULL DEFAULT 0`. La versión de
esquema MUST ser 3. Al abrir un almacén v2 MUST migrarse a v3 con un `ALTER TABLE` que añada la
columna con valor 0, MUST NOT re-cifrar ninguna credencial y MUST NOT pedir secretos
adicionales. Un almacén nuevo MUST crearse directamente en v3 con `key_epoch = 0`.

`CredentialStore::key_epoch()` MUST exponer el valor actual y MUST funcionar tanto en v3 como en
un almacén en claro (v1), donde MUST devolver 0.

#### Scenario: almacén v2 migra a v3

- **WHEN** se abre un almacén con `user_version = 2` y credenciales cifradas
- **THEN** el esquema queda en `user_version = 3`, `key_epoch` vale 0 y todas las credenciales
  siguen descifrándose con la clave y el proveedor previos

#### Scenario: almacén nuevo

- **WHEN** se crea un almacén desde cero
- **THEN** nace en `user_version = 3` con `key_epoch = 0`

#### Scenario: almacén en claro

- **WHEN** se consulta `key_epoch()` en un almacén v1 sin cifrar
- **THEN** devuelve 0 sin error

### Requirement: `rekey` incrementa la generación

`CredentialStore::rekey(new_key, provider)` MUST incrementar `key_epoch` en una unidad dentro de
la misma transacción que re-cifra el canario, re-cifra los blobs y actualiza `provider`. Si la
transacción no llega a commit, MUST NOT cambiar `key_epoch` ni ningún otro dato.

#### Scenario: cambio de proveedor exitoso

- **WHEN** `rekey` termina con commit
- **THEN** `key_epoch` es el anterior más uno y el almacén se desbloquea con la clave nueva

#### Scenario: rekey fallido

- **WHEN** `rekey` falla antes del commit
- **THEN** `key_epoch`, `provider` y los blobs quedan exactamente como estaban y el almacén se
  sigue desbloqueando con la clave anterior

### Requirement: Inserción condicionada al epoch

`CredentialStore::insert_credential` MUST recibir el epoch esperado y MUST verificarlo dentro de
la transacción de escritura: MUST leer `key_epoch` y, si no coincide con el esperado, MUST hacer
rollback y MUST devolver `Error::EpochConflict`. En ese caso MUST NOT persistirse ninguna fila ni
ningún cambio parcial. Un `create` que cifró con la clave vieja MUST NOT llegar a disco.

#### Scenario: epoch vigente

- **WHEN** el epoch esperado coincide con el de `storage_config`
- **THEN** la credencial se inserta cifrada y el commit se completa

#### Scenario: epoch obsoleto

- **WHEN** el epoch esperado es menor que el actual porque hubo un `rekey`
- **THEN** la inserción falla con `EpochConflict`, el número de credenciales no cambia y la
  tabla no queda bloqueada ni con filas huérfanas
