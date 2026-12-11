# Handoff — immurok-passkey — 2026-12-11

## Objetivo de la sesión
1. (cerrado) Diagnosticar el "no detecta el puente desde Brave" al registrar passkeys en Pocket ID.
2. (en curso) Change OpenSpec `invalid-state-fallback`: permitir passkeys de respaldo haciendo fallback ante `INVALID_STATE`.

## Estado
- Hecho: causa raíz del fallo original — **la allowlist `allowed_rp_ids` es comparación EXACTA por host** y el usuario probaba `pocketid.atareao.es`, no listada → el host devolvía `ORIGIN_NOT_ALLOWED` → fallback nativo → "no detecta".
- Hecho: `~/.config/immurok-passkey/config.toml` con `pocketid.atareao.es` y `pocketid.preemer.es` (+ backups `config.toml.bak-*`). Ahora: `["pocketid.territoriolinux.es", "pocketid.atareao.es", "pocketid.preemer.es", "gitea.territoriolinux.es", "localhost"]`.
- **Recuperado el acceso a `pocketid.preemer.es`** (incidente: la única passkey era "Bitwarden Passkey", que falló; único usuario `atareao` es el único admin → token de un solo uso). Ahora la credencial registrada es **immurok**; la de Bitwarden se eliminó.
- Hecho: change `invalid-state-fallback` (issue #21): proposal + design + specs + tasks validados (`openspec validate`). RED→GREEN completado por `@frontend-dev`: `extension/inject.js` ya no lanza `InvalidStateError` ante `INVALID_STATE` → fallback nativo sin reenviar al puente. Tests 72/72 verdes; `cargo test/clippy/fmt` OK.
- Rama actual: `feature/invalid-state-fallback` (desde `development`). Pendiente de auditoría y cierre.

## Incidente Pocket ID (procedimiento, para reutilizar)
Recuperación del admin bloqueado (passwordless) en F2/Podman (`new_preemer`, volumen `pocketid-data`):
```bash
ssh new_preemer 'sudo -n -u runner podman exec pocketid /app/pocket-id one-time-access-token atareao'
# imprime URL https://pocketid.preemer.es/lc/<token> válida 1h; añadir passkey en los primeros 10 min
```
La BD es SQLite en `/home/runner/.local/share/containers/storage/volumes/pocketid-data/_data/pocket-id.db` (no hay `sqlite3` en host; se lee con `python3` en modo `mode=ro`).

## Pocket ID `preemer` — estado final (2026-12-11)
- `pocketid.preemer.es` (new_preemer, Podman rootless `runner`, v3.0.0) tenía un único usuario `atareao` (único admin) con una sola passkey de Bitwarden que falló → quedó fuera.
- Recuperado con `one-time-access-token` (SSH) y ampliado a **3 credenciales**: `immurok` (escritorio BLE), `Android` y `Bitwarden Passkey` (móvil). Ya no hay punto único de fallo.
- El flujo ES→móvil por caBLE (QR) **no funciona** en escritorio Brave/Linux (falla igual con immurok desactivado ⇒ es del navegador, no de immurok). Alternativa usada: login code `/lc/<token>` abierto en el móvil → Add passkey con el authenticator del móvil.
- Trampa del login code: `/lc/<token>` redirige a `/login/alternative/code?code=<token>`; si el campo no se prerrellena hay que **teclear el código a mano** (12 chars) y pulsar Sign in. El código se canjea con `exchangeOneTimeAccessToken` solo al pulsar.
- Recomendación: borrar credenciales que no funcionen para no confundir; mantener immurok + 1 móvil como mínimo.

## Release
- **v0.3.0 publicado** (2026-12-11): tag sobre `main`, Release de GitHub con `immurok-passkey-0.3.0.zip` (Chrome) y `immurok-passkey-0.3.0-firefox.zip`. Incluye el fix del ID de extensión (#19) y el fallback `INVALID_STATE` (#22).
- Pendiente manual: publicar en stores con `publish-stores.yml` (workflow_dispatch; requiere secretos CWS_* y AMO_*).

## Pendiente
- ✅ **PR #22 MERGEADO en `development`** (commit 03e597b): change archivado, spec `browser-extension` mergeada, docs y plan actualizados. Auditoría `@react-reviewer` APROBADA; CI completa en verde. Rama limpiada.
- E2E manual: RP con credencial immurok ya registrada → *Add passkey* → aparece el selector nativo y se puede añadir una passkey de respaldo (Bitwarden/otra) SIN desactivar la extensión.
- Mergear PR #20 (`development → main`) si sigue abierto: `gh pr checks 20 && gh pr merge 20 --merge`.
- Recomendación operativa: registrar 2ª passkey de respaldo en `pocketid.preemer.es` (sigue con un solo admin).

## Metodología / reglas
SDD + TDD (spec en `openspec/` antes de código). Rama `feature/*` desde `development`; PR a `development` vía `gh`; hotfix desde `main`. Commits gitmoji + conventional commits. Verificación: `cargo test --all`, `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings`, `just ext-check`, `just ext-test`.

## Riesgos y notas
- **Regla de oro**: cada RP se añade **host a host** en `allowed_rp_ids`; sin comodines. Lo no listado → fallback nativo.
- El host nativo se lanza fresco en cada `sendNativeMessage`: los cambios de config se aplican sin reiniciar Brave (basta recargar la pestaña del RP).
- Tras cargar/recargar la extensión, los `content_scripts` solo actúan en páginas cargadas **después**: recargar la pestaña del RP antes de probar.
- immurok NO aparece como opción en el diálogo de Brave: sustituye el diálogo y dispara la huella BLE directamente.
- El guard de duplicados vive en el host (`src/webauthn/flow.rs`, `excludeCredentials`); el cliente solo decide el fallback.
