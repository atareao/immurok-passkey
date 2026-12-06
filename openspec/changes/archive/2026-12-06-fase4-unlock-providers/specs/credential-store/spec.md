# Spec Delta

## Purpose

Persiste qué proveedor desbloquea el almacén y garantiza que cambiarlo re-cifra todo o nada.

## ADDED Requirements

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
