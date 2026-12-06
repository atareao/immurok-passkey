# Tasks — CLI de PIN (fase3-cli-pin)

> Flujo: RED → GREEN → REFACTOR. Sin `unwrap/expect/panic` en producción.

## T1 — Comando `pin status`
- [x] `src/cli/pin.rs` con `pub fn status(store: &CredentialStore, out: &mut impl Write)`
- [x] Test v1 → "not encrypted (schema v1)"; v2 → "encrypted (schema v2)"

## T2 — Lector de PIN por stdin
- [x] `pub fn read_pin(reader: &mut impl BufRead, prompt: &str, out: &mut impl Write)`
- [x] Tests: lectura con salto de línea final, rechazo < 4 y > 128, PIN nunca en la salida
- [x] Argparse: `pin status|migrate|rotate` sin ninguna opción `--pin`

## T3 — `pin migrate`
- [x] `pub fn migrate(store: &mut CredentialStore, pin: &str, out: &mut impl Write)`
- [x] Test v1 con N credenciales: `schema_version=2`, `encrypted_blob` no nulo, `private_key_der` NULL,
      `kdf_salt`/`canary` presentes, `list` intacto
- [x] Test idempotente: segunda ejecución informa `migrated: 0` y exit 0
- [x] Test PIN incorrecto sobre v2: error, base sin cambios

## T4 — `pin rotate`
- [x] `pub fn rotate(store: &mut CredentialStore, old_pin: &str, new_pin: &str, out: &mut impl Write)`
- [x] Test: tras rotar, `unlock(nuevo)` OK y `unlock(viejo)` falla con `InvalidPin`
- [x] Test: PIN actual incorrecto deja todo intacto

## T5 — Cableado en `src/main.rs`
- [x] `Command::Pin { action }` con `Migrate`, `Rotate`, `Status`
- [x] Códigos de salida: 0 éxito, 1 error de dominio, 2 error de uso
- [x] `main` abre el store por `CredentialStore::open_default()` y llama a la función

## T6 — E2E
- [x] `tests/cli_pin.rs`: crea BD v1 temporal con 2 credenciales, migra, rota y verifica
      con `get`/firma que el PIN nuevo funciona y el viejo no
- [x] Documentar copia de seguridad previa y PIN por stdin en `docs/cli-pin.md`

## T7 — Cierre
- [x] `cargo test --all` verde, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`
- [x] Auditoría `rust-reviewer` (4 mayores + 9 menores corregidos y verificados)
- [x] E2E manual en Brave: PIN en create, `INVALID_PIN` → PIN-retry, picker, rotación
      (BD real migrada: 6 → 10 credenciales, 0 `private_key_der`, sign_count subiendo)
- [x] `openspec archive fase3-cli-pin`, commit gitmoji, PR a `development`
