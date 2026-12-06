# Spec Delta

## Purpose
Implementar el almacenamiento persistente de credenciales cifradas en SQLite, incluyendo migración de v1 (claro) a v2 (cifrado) y soporte para credenciales residentes.

## ADDED Requirements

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