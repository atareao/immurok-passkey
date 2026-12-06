# Spec Delta

## Purpose

Versiona la generación de la clave maestra en el propio almacén para que ningún escritura pueda
usar una clave ya reemplazada, y mantiene la migración de esquemas existente.

## ADDED Requirements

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

## MODIFIED Requirements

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
