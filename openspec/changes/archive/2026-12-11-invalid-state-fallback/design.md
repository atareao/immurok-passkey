# Design — Fallback en `INVALID_STATE`

## Context

Ver `proposal.md` — Why. Hoy `inject.js` intercepta `create` en orígenes permitidos y, ante
`ok:false`, delega en el método original **salvo** `INVALID_STATE`, que lanza `InvalidStateError`
(PLAN §4.1, D7). El host emite `INVALID_STATE` desde el guard de `excludeCredentials`
(`src/webauthn/flow.rs`) cuando alguno de los IDs excluidos ya está en su almacén para ese `rpId`.

## Goals / Non-Goals

- Goal: que el usuario pueda añadir una passkey de respaldo desde otro proveedor con immurok activo.
- Non-goal: permitir a immurok registrar dos credenciales para el mismo `rpId` y usuario; el guard
  de duplicados del host se mantiene.

## Decisions

### D1 — `INVALID_STATE` hace fallback en el cliente

Se elimina la rama especial que lanzaba `InvalidStateError` y se cae al
`return delegate(fallback, options)` común.

- Por qué: el fallback no puede crear duplicados de immurok (immurok ya declinó y no se reejecuta);
  el método nativo capturado es el del navegador u otra extensión.
- Alternativa descartada: mantener el bloqueo y documentar "desactiva la extensión para añadir un
  respaldo" — peor UX y sorpresa para el usuario.

### D2 — Sin cambios en host ni wire

`INVALID_STATE` se sigue emitiendo igual; solo cambia cómo lo consume la extensión. Sin migración
ni cambios de esquema.

### D3 — Los otros no-fallback se mantienen

`create` con reconstrucción fallida tras `ok:true` (posible credencial ya persistida) y
`BRIDGE_TIMEOUT` en `create` siguen SIN fallback: ahí sí podría crearse una credencial duplicada.

## Risks / Trade-offs

- [El navegador ofrece crear una passkey cuando el usuario solo quería reintentar con immurok]
  → El usuario sigue eligiendo; immurok no vuelve a ejecutarse, así que no hay duplicado de immurok.
- [Regresión del "no duplicar credenciales del cliente"] → Cubierto por un test que asegura que el
  fallback NO reenvía al puente.

## Migration Plan

Sin migración. Despliegue: recargar la extensión. Rollback: revertir el cambio de `inject.js`.

## Open Questions

Ninguna.
