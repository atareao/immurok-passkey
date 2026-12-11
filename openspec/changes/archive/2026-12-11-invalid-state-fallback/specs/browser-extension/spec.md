# Spec Delta

## Purpose

Permitir passkeys de respaldo: cuando immurok declina por credencial ya registrada, el navegador
debe poder ofrecer otro autenticador en lugar de abortar.

## MODIFIED Requirements

### Requirement: Fallback transparente

Ante `ok: false`, el hook MUST invocar inmediatamente el método original con las opciones
originales, **incluido** el código `INVALID_STATE`, de modo que el navegador muestre su selector y
otro proveedor pueda registrar una passkey de respaldo. El fallback MUST NOT reenviar la petición al
puente (immurok ya declinó y no ha persistido nada), con lo que no se crean credenciales duplicadas
de immurok. El resto de códigos mantienen el mismo comportamiento.

#### Scenario: Huella fallida

- **WHEN** el host devuelve `USER_VERIFICATION_FAILED`
- **THEN** la página recibe el resultado del autenticador nativo del navegador

#### Scenario: Credencial duplicada

- **WHEN** el host devuelve `INVALID_STATE` a un `create`
- **THEN** el hook invoca el método original (selector nativo) sin reenviar la petición al puente
- **AND** la promesa resuelve con el resultado del autenticador que el usuario elija (p. ej. una passkey de respaldo)

#### Scenario: Sin bucle al puente

- **WHEN** el fallback de `INVALID_STATE` invoca el método original
- **THEN** no se emite una segunda petición al host nativo para la misma `options`
