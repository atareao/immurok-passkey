# CLI de PIN para activar el cifrado en reposo

## Why

La Fase 2 implementa cifrado en reposo (age + Argon2id) y una API de storage para migrar
(`migrate_to_encrypted`) y rotar (`rotate_pin`), pero **ningún camino de producción las invoca**:
solo los tests. En la BD real `schema_version` sigue siendo 1, así que `resolve_session()`
devuelve `None`, no se pide PIN, `private_key_der` queda en claro y el flujo cifrado
(`INVALID_PIN`, PIN-retry, rotación) no se puede ejercitar ni usar. El E2E manual de Fase 2
(issue #6) lo confirmó: usernameless funciona, pero en claro.

## What Changes

- Nuevo subcomando `immurok-passkey pin` con tres acciones:
  - `pin status`: informa de la versión de esquema y si el almacén está cifrado.
  - `pin migrate`: migra v1(claro)→v2(cifrado) de forma atómica e idempotente.
  - `pin rotate`: rota el PIN re-cifrando canario y blobs en una transacción.
- El PIN se lee **por stdin**, nunca por argumentos de línea de comandos (no debe aparecer en
  el historial del shell ni en `ps`).
- Nuevas funciones en `src/cli/pin.rs` (testables con `BufRead`/`Write` inyectados) y su
  cableado en `src/main.rs`.
- Tests unitarios de CLI y un E2E que migra una BD v1 real, verifica que no queda
  `private_key_der`, que el PIN viejo deja de valer tras la rotación y que las firmas siguen
  siendo válidas.

## Impact

- Capability afectada: `cli-install` (CLI del proyecto).
- Sin cambios en el protocolo Native Messaging ni en la extensión.
- Base de datos: pasa de v1 a v2 al ejecutar `pin migrate` (irreversible por diseño, con copia
  de seguridad recomendada en la documentación).
- Habilita el E2E cifrado de Fase 2 (PIN prompt, PIN-retry, `SELECTION_REQUIRED`, rotación).
