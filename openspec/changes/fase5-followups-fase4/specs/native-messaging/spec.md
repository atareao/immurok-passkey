# Spec Delta

## Purpose

Ata la sesión de descifrado a la generación de la clave para que un cambio de proveedor en
caliente no produzca credenciales indescifrables.

## ADDED Requirements

### Requirement: Sesión ligada a la generación de la clave

`resolve_session` MUST devolver, junto con la clave maestra, el `key_epoch` leído en ese momento
y el proveedor resuelto. Toda petición que escriba en el almacén (`create`) MUST propagar ese
epoch hasta la inserción, que lo verificará dentro de su transacción.

Si la inserción detecta que el epoch cambió, el host MUST responder `STORAGE_ERROR` con un
mensaje que empiece por `rekey conflict`, MUST NOT reintentar por su cuenta, MUST NOT devolver
datos de credenciales y MUST dejar el almacén intacto y desbloqueable con el proveedor nuevo.

#### Scenario: create en vuelo durante un rekey

- **WHEN** un `create` resuelve la sesión con epoch N, se ejecuta `rekey` (epoch N+1) y después
  llega el `INSERT` de ese `create`
- **THEN** el host responde `STORAGE_ERROR` con mensaje `rekey conflict: ...`, la credencial no
  se persiste y el almacén se sigue abriendo con la clave nueva

#### Scenario: sesión resuelta después del rekey

- **WHEN** el `create` resuelve la sesión después de que el `rekey` haya hecho commit
- **THEN** usa el epoch nuevo y la credencial se persiste cifrada con la clave vigente

### Requirement: Proveedor TPM2 no compilado

Si el host se compiló sin la feature `tpm2` y el proveedor activo es `tpm2`, `resolve_session`
MUST responder `UNLOCK_UNAVAILABLE` con el mensaje `built without tpm2 support` y MUST NOT
intentar cargar la biblioteca TPM.

#### Scenario: get con proveedor tpm2 en build sin feature

- **WHEN** llega un `get` y el binario se compiló con `--no-default-features`
- **THEN** la respuesta es `UNLOCK_UNAVAILABLE` con `built without tpm2 support` y no se filtra
  ningún dato del almacén
