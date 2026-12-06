# Spec Delta

## Purpose

Ajusta la resolución de la sesión de descifrado al proveedor activo, sin cambiar el protocolo.

## ADDED Requirements

### Requirement: Resolución de sesión según el proveedor

El host MUST resolver la clave maestra según `storage_config.provider`: con `pin` MUST exigir
`pin` en la petición (`INVALID_PIN` si falta o no valida); con `keyring` o `tpm2` MUST ignorar el
campo `pin` si llega y MUST NOT pedirlo. Si el material del proveedor no está disponible MUST
responder `UNLOCK_UNAVAILABLE`. MUST NOT existir ningún camino que descifre sin clave ni que
degrade a texto claro.

#### Scenario: create sin PIN con keyring

- **WHEN** llega `create` sin `pin` y el proveedor es `keyring`
- **THEN** la credencial se crea y se persiste cifrada con la clave del keyring

#### Scenario: get con PIN en un almacén keyring

- **WHEN** llega `get` con un `pin` cualquiera y el proveedor es `keyring`
- **THEN** el PIN se ignora y la operación se resuelve con la clave del keyring

#### Scenario: TPM sin acceso

- **WHEN** el proveedor es `tpm2` y el TPM no responde
- **THEN** la respuesta es `UNLOCK_UNAVAILABLE` y no se filtran datos de credenciales
