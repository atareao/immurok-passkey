# PLAN-003 — CLI de PIN (migrate / rotate-pin)

- **Issue:** [#6](https://github.com/atareao/immurok-passkey/issues/6)
- **Change OpenSpec:** `fase3-cli-pin`
- **Rama:** `feature/cli-pin` (desde `development`)
- **Motivo:** `migrate_to_encrypted()` y `rotate_pin()` solo se invocaban desde tests; el cifrado
  en reposo de la Fase 2 no era alcanzable por el usuario (BD siempre en `schema_version = 1`).

## Objetivo

Exponer el ciclo de vida del PIN desde la CLI, sin tocar el protocolo Native Messaging:
`pin status`, `pin migrate` y `pin rotate`, con el PIN leído por stdin.

## Hitos

- [x] M0 Bootstrap: issue #6, change OpenSpec `fase3-cli-pin`, rama `feature/cli-pin`
- [x] M1 `src/cli/pin.rs`: `status` (v1/v2) + lector de PIN por stdin (4..=128, sin echo, nunca en argv)
- [x] M2 `migrate`: atómico e idempotente sobre `CredentialStore::migrate_to_encrypted`
- [x] M3 `rotate`: atómico con rollback sobre `CredentialStore::rotate_pin`
- [x] M4 Cableado en `src/main.rs` (`Command::Pin`), códigos de salida 0/1/2
- [x] M5 Tests: unit de CLI + `tests/cli_pin.rs` E2E (migra BD real, rota, firma con PIN nuevo)
- [x] M6 Documentación `docs/cli-pin.md` (copia de seguridad previa, PIN por stdin, irreversible)
- [x] M7 Cierre: `openspec archive`, commit gitmoji, PR a `development`, archivar este plan

## Criterios de aceptación

- Tras `pin migrate`: `schema_version = 2`, `encrypted_blob` no nulo, `private_key_der` NULL,
  `kdf_salt` y `canary` presentes; `list` sigue funcionando.
- Segunda ejecución de `pin migrate` ⇒ `migrated: 0`, exit 0.
- Tras `pin rotate`: el PIN viejo da `INVALID_PIN`, el nuevo descifra y firma.
- Fallo a mitad ⇒ rollback, base byte-idéntica.
- PIN por argv ⇒ error de uso (exit 2). PIN < 4 o > 128 ⇒ error sin tocar la BD.
- `cargo test --all` verde, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`.

## Verificación

- Unit + E2E en Rust; auditoría `rust-reviewer`.
- E2E manual en Brave Origin: PIN en `create`, `INVALID_PIN` → PIN-retry, picker con varias
  residentes, rotación desde CLI y firma posterior.

## Cierre

Completado el 2026-12-06. PR #7 fusionado en `development` (commit `e603529`).
E2E cifrado validado en Brave Origin sobre la BD real: 10 credenciales, 10 cifradas, 0 en claro.
Verificación final: 267 tests Rust + 63 extensión; CI `rust` y `extension` en verde.
