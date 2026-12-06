# Fase 2 — Cifrado en reposo y credenciales residentes

## Qué es

Segunda fase del puente WebAuthn/Passkey `immurok-passkey`. Añade tres pilares sobre la
Fase 1 (que ya hacía registro/login E2E con Pocket ID):

1. **Cifrado en reposo** de la clave privada (`private_key_der`, PKCS#8 DER) con `age`
   y clave maestra derivada del PIN vía **Argon2id**; migración automática e idempotente
   del almacén v1 (claro) a v2 (cifrado).
2. **Credenciales residentes (discoverable)** y autenticación **usernameless**
   (`allowCredentials: []`) con varias credenciales por RP y selección en la extensión.
3. **Publicación** de la extensión MV3 en Chrome Web Store y Firefox AMO.

## Principio de seguridad

La **clave privada nunca sale del host Rust**: el host descifra y **firma**; la extensión
solo recibe la aserción (`signature`, `authenticatorData`, `userHandle`). El **PIN** viaja
solo por `chrome/browser.runtime.sendMessage` (mundo ISOLATED → background), nunca por
`window.postMessage`, y no se cachea entre peticiones (se deriva una `PinSession` por frame).

## Ficheros implicados

### Rust
- `src/crypto/age_wrapper.rs` (+ `mod.rs`): `MasterKey` (ZeroizeOnDrop), `Argon2Params`,
  `AgeEncryptor` (`derive_master_key`, `from_master_key_with_salt`, `encrypt`, `decrypt`,
  `rotate_pin` con `RotationSet`), `EncryptedBlob`, `generate_salt`.
- `src/storage/sqlite.rs`: esquema v2 (`encrypted_blob`, `discoverable`, `user_display_name`),
  `storage_config` (`schema_version`, `kdf_salt`, `canary`), `unlock(pin)->PinSession`,
  `migrate_to_encrypted` (idempotente), `insert_with`, `list_discoverable`,
  `find_discoverable_by_id_with`, `rotate_pin` (atómica), compat Fase 1.
- `src/webauthn/types.rs`: `NativeRequest::Discoverable|Cancel`, `pin`, `credentialId`,
  `residentKey`/`requireResidentKey`, `DiscoverableCredential`, `credProps`.
- `src/webauthn/flow.rs`: rama `discoverable`, `get` usernameless (selector/única),
  `resolve_session` por frame, `sign_assertion`, `create` residente.
- `src/webauthn/attestation.rs`: `build_auth_data` sin bits RFU; residencia vía `credProps`.
- `src/error.rs`: `InvalidPin`→`INVALID_PIN`, `DecryptionFailed`/`CryptoError`→`CRYPTO_ERROR`,
  `SelectionRequired`→`SELECTION_REQUIRED`.

### Extensión (vanilla JS MV3)
- `extension/inject.js`: hook `navigator.credentials` (MAIN), detecta `allowCredentials`
  vacío / `mediation:"conditional"`, mapea `authenticatorSelection.residentKey`.
- `extension/content.js`: relay ISOLATED, `PinPrompt` + `CredentialPicker` en Shadow DOM,
  escudo de eventos en `window`-captura (el PIN no llega a `document`), PIN-retry,
  validación de entrada, `rpId` atado al origin.
- `extension/background.js`: service worker, Native Messaging (promesa `browser.*`/callback
  `chrome.*`), acción `discoverable`.
- `extension/scripts/{make-icons,zip,package}.mjs`: iconos PNG y zip reproducible (sin deps).

## Cómo funciona

### Cifrado y migración
- Al abrir con PIN, se deriva la clave maestra con Argon2id y se valida contra un **canary**
  (`storage_config`); PIN erróneo ⇒ `INVALID_PIN`.
- `migrate_to_encrypted`: v1(claro)→v2(cifrado) en una transacción `IMMEDIATE`; re-cifra
  `private_key_der` a `encrypted_blob` y lo deja `NULL` en disco. Idempotente (v2 = no-op
  que valida el PIN).

### Usernameless
1. El RP llama `get` con `allowCredentials: []`. La extensión pide PIN y llama `discoverable`.
2. El host valida el PIN, lista metadatos (`list_discoverable(rp_id)`).
3. El usuario elige en el picker; la extensión llama `get` con `credentialId` + `pin`.
4. El host descifra esa credencial (filtrada por `rp_id`), firma y devuelve la aserción.
   Varias residentes sin `credentialId` ⇒ `SELECTION_REQUIRED`.

### Rotación de PIN
- `CredentialStore::rotate_pin(old,new)`: valida el PIN viejo, re-cifra canario + todos los
  blobs **en memoria** (el salt no cambia), y persiste en **una transacción**. Si el commit
  falla, rollback: disco byte-idéntico y PIN viejo sigue válido.

## Configuración

- Almacén por defecto: `default_db_path()` / `resolve_db_path()` (permisos 0700/0600).
- Parámetros Argon2id (`Argon2Params`): m=64 MiB, t=3, p=4 (del formato del hash); validados
  con cotas. `kdf_salt` (16 B) y `canary` viven en `storage_config`.
- Sin TPM en esta fase (feature opcional diferida).

## Cómo habilitar / desplegar

- **Extension**: `just ext-package` genera `dist/immurok-passkey-0.2.0.zip` (Chrome) y
  `-firefox.zip`. Chrome no carga el manifest fuente tal cual (background dual); usar el zip.
- **Host nativo**: `just install` (o `cargo install --path . --force`). E2E manual con
  Brave Origin + Pocket ID (usernameless) y el harness de Firefox.

## Pruebas

- Rust: `cargo test --all` (**237**), `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`.
- Extensión: `just ext-check` y `just ext-test` (**63**), `just ext-package`.
- E2E: `tests/e2e_usernameless.rs`, `tests/e2e_pin_rotation.rs`, `tests/storage/pin_rotation.rs`.

## Decisiones

- Sin `sqlx`: se usa **rusqlite síncrono** (stack real del repo).
- Residencia indicada por `credProps.rk` en la respuesta, **sin** usar bits RFU del `authData`.
- La clave privada nunca cruza el Native Messaging; firma en el host.
- `Discretized`/PIN por petición (sin caché de clave) para limitar la ventana en memoria.

## Follow-ups

- TPM2 sealed storage (feature `tpm`).
- MFA combinado, sincronización cloud, UI de cambio/recuperación de PIN.
- Fusionar/usar canónicamente la doble forma de respuesta (`response` anidada vs campos planos)
  en una versión futura (compat Fase 1 hoy).
- Revisión de política de Chrome Web Store para `nativeMessaging`.
