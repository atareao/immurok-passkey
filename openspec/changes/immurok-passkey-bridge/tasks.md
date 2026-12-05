# Tasks

## 1. Bootstrap

- [ ] 1.1 Crear `src/lib.rs` y dejar `src/main.rs` como entrada fina; declarar módulos vacíos compilables.
- [ ] 1.2 Añadir dependencias de `Cargo.toml` (`url` incluida) y `tempfile` en `[dev-dependencies]`; `cargo check` limpio.
- [ ] 1.3 Crear `justfile` (`fmt`, `fmt-check`, `lint`, `test`, `check`, `build`, `install`, `ext-check`) y `.gitignore` para `target/` y `dist/`.
- [ ] 1.4 Añadir CI de GitHub Actions con `cargo fmt --check`, `clippy -D warnings` y `cargo test`.

## 2. Configuración y política de origen (TDD)

- [ ] 2.1 RED: tests de defaults, precedencia `IMMUROK_PASSKEY_CONFIG`/`XDG_CONFIG_HOME`, TOML inválido y `verify_timeout_secs < 35`.
- [ ] 2.2 RED: tests de `allowed_rp_ids` vacío (fail-closed), coincidencia exacta, RP ausente y `rpId` distinto del host del origen.
- [ ] 2.3 RED: tests de origen `https`, `http://localhost`, `http://127.0.0.1`, puerto explícito, userinfo y subdominio no permitido.
- [ ] 2.4 RED: tests de `allowed_extension_origins` (`chrome-extension://<id>/` con y sin barra, ID de Firefox, lista vacía).
- [ ] 2.5 GREEN: implementar `config.rs` y la validación de origen hasta que 2.1–2.4 pasen.

## 3. Native Messaging (TDD)

- [ ] 3.1 RED: round-trip de frame, payload vacío, payload de 1 MiB, payload de 1 MiB + 1 y frame truncado.
- [ ] 3.2 RED: JSON malformado, `id` ausente, `action` desconocida y campos obligatorios ausentes.
- [ ] 3.3 GREEN: implementar `ipc/native_msg.rs` (lectura/escritura con `u32` nativo, límite 1 MiB, flush).
- [ ] 3.4 RED: test de integración que lanza el binario, envía un frame `create`/`get` contra un daemon mock y comprueba que stdout solo contiene frames.
- [ ] 3.5 GREEN: implementar el bucle host hasta EOF en `lib.rs`/`main.rs`, con logs exclusivamente a stderr.

## 4. Cliente del daemon (TDD)

- [ ] 4.1 RED: mock de `UnixListener` que responde `OK:MATCH`, `OK:NO_MATCH`, `ERROR:NOT_CONNECTED`, `DENY:x` y una línea con formato inválido.
- [ ] 4.2 RED: timeout con un listener que no responde, socket inexistente, permiso denegado y cierre inmediato (reset).
- [ ] 4.3 RED: verificar que la petición enviada es exactamente `FP:VERIFY\n` y que no se abre más de una conexión por operación.
- [ ] 4.4 GREEN: implementar `ipc/immurok.rs` con lectura acotada y mapeo a `Verified`, `Denied`, `Unavailable`, `Timeout`.

## 5. Criptografía y WebAuthn (TDD)

- [ ] 5.1 RED: generar par P-256, codificar COSE_Key y decodificarlo con `ciborium`; comprobar claves `1`, `3`, `-1`, `-2`, `-3` y longitudes de 32 bytes.
- [ ] 5.2 RED: exportar/importar PKCS#8 DER y verificar una firma DER con `VerifyingKey`.
- [ ] 5.3 RED: `authData` de atestación con `rpIdHash = SHA-256(rp_id)`, flags `0x45`, `signCount = 1`, AAGUID cero, longitud 32 y offsets exactos.
- [ ] 5.4 RED: `attestationObject` decodificable con `fmt = "none"`, `attStmt = {}` y `authData` idéntico al construido.
- [ ] 5.5 RED: `clientDataJSON` exacto (orden de claves, sin espacios, `crossOrigin:false`) y eco literal del `challenge`.
- [ ] 5.6 RED: `authData` de aserción de 37 bytes, flags `0x05` y contador big-endian; firma sobre `authData || SHA-256(clientDataJSON)`.
- [ ] 5.7 GREEN: implementar `webauthn/crypto.rs`, `attestation.rs` y `assertion.rs` hasta que 5.1–5.6 pasen.

## 6. Almacenamiento (TDD)

- [ ] 6.1 RED: crear directorio `0700` y DB `0600`; esquema e índice presentes tras abrir.
- [ ] 6.2 RED: insertar credencial, detectar duplicado, buscar por `rpId`, filtrar por `allowCredentials` y ordenar por `last_used_at`.
- [ ] 6.3 RED: incremento atómico de `sign_count` (dos incrementos consecutivos dan 2 y 3) y actualización de `last_used_at`.
- [ ] 6.4 RED: `list` con datos y `revoke` por prefijo único/ambiguo/inexistente.
- [ ] 6.5 GREEN: implementar `storage/sqlite.rs` con transacciones y `UPDATE … RETURNING`.

## 7. Flujo de registro (TDD)

- [ ] 7.1 RED: `create` con daemon `OK:MATCH` genera credencial, persiste una fila y devuelve `attestationObject` verificable.
- [ ] 7.2 RED: `excludeCredentials` existente devuelve `INVALID_STATE` sin invocar al daemon.
- [ ] 7.3 RED: `OK:NO_MATCH`, `ERROR:*` y timeout devuelven respectivamente `USER_VERIFICATION_FAILED`, `DAEMON_UNAVAILABLE` y `VERIFY_TIMEOUT` sin persistir.
- [ ] 7.4 RED: `require_uv_on_register = false` no invoca al daemon; origen y RP no permitidos se rechazan antes de cualquier efecto.
- [ ] 7.5 GREEN: implementar `webauthn/flow.rs` (rama create) y el router de peticiones.

## 8. Flujo de autenticación (TDD)

- [ ] 8.1 RED: `get` con credencial y `OK:MATCH` devuelve firma DER verificable con la clave pública almacenada y `sign_count` incrementado.
- [ ] 8.2 RED: `allowCredentials` filtra; sin coincidencias devuelve `NOT_ALLOWED` sin invocar al daemon.
- [ ] 8.3 RED: `OK:NO_MATCH` y timeout no incrementan el contador ni devuelven firma.
- [ ] 8.4 RED: `userHandle` coincide con `user_id` almacenado y `authData` tiene 37 bytes con flags `0x05`.
- [ ] 8.5 GREEN: implementar la rama get del flujo hasta que 8.1–8.4 pasen.

## 9. CLI (TDD)

- [ ] 9.1 RED: `install --extension-id` en un `HOME` temporal crea manifiestos Chromium/Chrome/Brave/Vivaldi (si existe el navegador) y Firefox, con ruta absoluta del ejecutable y `0600`/`0644` correctos.
- [ ] 9.2 RED: `allowed_origins` contiene solo `chrome-extension://<id>/` y `allowed_extensions` solo el ID de Firefox; ID inválido o vacío devuelve error.
- [ ] 9.3 RED: `list` muestra `rp_id`, `user_name`, `sign_count`, `last_used_at` y prefijo hex; `revoke` con prefijo ambiguo falla y con prefijo único borra una fila.
- [ ] 9.4 GREEN: implementar `cli/install.rs` y `cli/mod.rs` hasta que 9.1–9.3 pasen.

## 10. Extensión

- [ ] 10.1 Crear `extension/manifest.json` MV3 con `service_worker` + `scripts`, `nativeMessaging`, content scripts `MAIN` e `ISOLATED` y `browser_specific_settings`.
- [ ] 10.2 Implementar `inject.js`: serialización base64url, hook de `create/get`, timeout de 60 s, reconstrucción de `PublicKeyCredential` y fallback salvo `INVALID_STATE`.
- [ ] 10.3 Implementar `content.js`: validación de `event.source`/`origin`, puente `runtime.sendMessage` y respuesta a MAIN.
- [ ] 10.4 Implementar `background.js`: `sendNativeMessage` con nombre `es.atareao.immurok.passkey` y mapeo de `lastError` a `HOST_UNAVAILABLE`.
- [ ] 10.5 Añadir `extension/test/harness.html` en `http://localhost` para probar create/get sin Pocket ID.
- [ ] 10.6 Verificar sintaxis con `node --check` y manifest con `jq -e`.

## 11. Documentación y verificación final

- [ ] 11.1 `README.md` con instalación, configuración y quickstart (incluido el ID de extensión desempaquetada).
- [ ] 11.2 `docs/webauthn-bridge.md` con arquitectura, flujos, configuración, errores, límites y follow-ups.
- [ ] 11.3 Ejecutar `just check`, `cargo clippy --all-targets -- -D warnings` y `node --check` sobre los tres scripts.
- [ ] 11.4 E2E manual en Chromium con Pocket ID: registro, login, incremento de `sign_count` y fallback con el dispositivo apagado.
- [ ] 11.5 E2E manual en Firefox con el manifiesto de `~/.mozilla/native-messaging-hosts/`.
- [ ] 11.6 Marcar hitos en `plans/PLAN-001.md` y archivar el change con `openspec archive immurok-passkey-bridge`.
