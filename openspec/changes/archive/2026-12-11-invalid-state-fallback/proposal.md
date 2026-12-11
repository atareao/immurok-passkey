# Fallback en `INVALID_STATE` para permitir passkeys de respaldo

## Why

Con una credencial de immurok ya registrada para un RP, cualquier "Add passkey" se bloquea con
*"Esta clave de acceso ya se había registrado"*: el host devuelve `INVALID_STATE` (guard de
`excludeCredentials`) y la extensión lo propaga sin fallback. Resultado: no se puede añadir una
passkey de respaldo desde otro proveedor (Bitwarden, llave física, otra máquina) sin desactivar
immurok, lo que deja al usuario a un solo fallo de quedarse fuera de su cuenta.

## What Changes

- La extensión (`extension/inject.js`) deja de tratar `INVALID_STATE` como excepción: pasa a
  **fallback** al método nativo, para que el navegador muestre su selector y otro proveedor pueda
  registrar una passkey de respaldo.
- No se crean duplicados de immurok: ante `INVALID_STATE` immurok no ha persistido nada y el
  fallback NO reenvía la petición al puente.
- **BREAKING (comportamiento):** desaparece el bloqueo duro de "credencial duplicada" en el lado
  cliente; el guard de duplicados sigue viviendo en el host.

## Capabilities

### New Capabilities
_(ninguna)_

### Modified Capabilities
- `browser-extension`: cambia el requirement *Fallback transparente* (`INVALID_STATE` deja de ser
  la excepción sin fallback).

## Impact

- Código: `extension/inject.js` (rama `INVALID_STATE` en `handle`), tests
  `extension/test/unit/inject.test.js`.
- Sin cambios en el host nativo ni en el wire: `INVALID_STATE` se sigue emitiendo igual.
- Docs: `docs/webauthn-bridge.md` (tabla de códigos y fallback) y nota de limitaciones.
