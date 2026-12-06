# crypto Specification

## Purpose
Implementación de cifrado en reposo usando `age` (X25519) y `Argon2id` para la derivación de clave maestra, asegurando la atomicidad de la rotación de PIN.

## Requirements

### Requirement: Contratos de cifrado y derivación
Los parámetros MUST ser `SALT_LEN: 16` y `MASTER_KEY_LEN: 32`. La clave maestra MUST ser un `MasterKey([u8; 32])` y se interpreta como identidad X25519 de age. Los parámetros Argon2id MUST ser `m=65536 KiB, t=3, p=4, hash_len=32`. El blob cifrado MUST usar el formato PEM de age (`-----BEGIN AGE ENCRYPTED FILE-----`). El salt MUST persistirse en `storage_config` (NO en el blob).

#### Scenario: Derivación determinista
- **WHEN** `derive_master_key` se llama dos veces con mismos inputs
- **THEN** ambas `MasterKey` son idénticas (32 bytes)

#### Scenario: Round-trip
- **WHEN** `encrypt` es seguido por `decrypt`
- **THEN** `decrypted == plaintext`

### Requirement: Contrato de rotación atómica
El salt NO DEBE cambiar al rotar el PIN. `rotate_pin` MUST derivar la clave nueva con el salt persistido. La rotación MUST ser un proceso de **preparación vs commit**: `rotate_pin` devuelve el nuevo `AgeEncryptor` sin reasignarse. El llamante (storage) aplica el nuevo encryptor **solo después** de persistir los blobs y el canario con éxito (commit SQL OK).

#### Scenario: Rotación exitosa
- **WHEN** `rotate_pin` se llama con PIN viejo/nuevo y todos los blobs/canario son re-cifrados
- **THEN** devuelve el nuevo `AgeEncryptor` y todos los blobs son accesibles con el PIN nuevo tras commit

#### Scenario: Rotación fallida
- **WHEN** `rotate_pin` falla en la persistencia (ej. fallo SQL)
- **THEN** devuelve `Err(Error::StorageError)` y la transacción revierte; blobs y canario quedan intactos

### Requirement: Códigos de error de wire
Los errores MUST usar códigos específicos: `Error::InvalidPin` → `USER_VERIFICATION_FAILED` y `Error::DecryptionFailed` → `CRYPTO_ERROR`.

#### Scenario: PIN incorrecto
- **WHEN** `decrypt` con clave derivada de PIN erróneo
- **THEN** devuelve `Err(DecryptionFailed)`

#### Scenario: Tamper
- **WHEN** se corrompe un byte del cuerpo armado del blob
- **THEN** devuelve `Err(DecryptionFailed)` sin panic

### Requirement: Zeroize estructural
La estructura `MasterKey` MUST implementar `ZeroizeOnDrop` para asegurar que los 32 bytes se pongan a cero al ser descartados.

#### Scenario: Descarte seguro
- **WHEN** `MasterKey` sale de scope
- **THEN** los 32 bytes son puestos a cero por `ZeroizeOnDrop`
