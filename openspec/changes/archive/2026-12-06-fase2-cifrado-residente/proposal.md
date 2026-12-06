# Change Proposal: Fase 2 — cifrado en reposo y credenciales residentes

## Intent

Elevar el puente WebAuthn/Passkey immurok a nivel de producción mediante tres pilares:

1. **Cifrado en reposo**: cifrar la clave privada (`private_key_der`, PKCS#8 DER) que
   hoy se guarda en claro, usando `age`/`rage` con clave maestra derivada del PIN vía
   Argon2id. Migración automática e idempotente del almacén v1 (claro) a v2 (cifrado).
   Soporte TPM2 (sealed storage) como feature opcional, fuera del alcance mínimo.

2. **Credenciales residentes (discoverable)**: soportar `residentKey: required/preferred`
   en registro y autenticación usernameless (`allowCredentials: []`) con varias
   credenciales por RP. Fase 1 solo resuelve el caso de credencial única
   (`find_unique_for_rp`); Fase 2 añade flag `discoverable`, índice por `rp_id`,
   listado de metadatos y selección en la extensión.

3. **Publicación en stores**: validar manifiesto MV3 e instalación para Chrome Web Store
   y Firefox AMO (iconos, permisos mínimos, empaquetado reproducible).

## Principio de seguridad

La **clave privada nunca sale del host Rust**. El host descifra y firma; la extensión
solo recibe la aserción firmada (`signature`, `authenticatorData`, `userHandle`). El PIN
viaja únicamente por `chrome.runtime.sendMessage` (mundo ISOLATED → background), nunca
por `window.postMessage`.

## Scope

### In Scope

**`src/crypto/` (Rust, nuevo):** `MasterKey` + `Zeroize`; `Argon2Params` (m=64 MiB, t=3, p=4);
`AgeEncryptor` (`derive_master_key`, `encrypt`, `decrypt`, `rotate_pin`) sobre `age`/`rage`.

**`src/storage/sqlite.rs` (Rust):** columnas v2 (`encrypted_blob`, `discoverable`,
`user_display_name`), `storage_config` (`schema_version`, `kdf_salt`, `canary`);
`open_encrypted`, `migrate_to_encrypted` (idempotente), `list_discoverable`,
`find_discoverable_by_id`. Compatibilidad con la API Fase 1 (`find`, `find_unique_for_rp`,
`bump_sign_count`, `list`, `revoke_prefix`).

**`src/webauthn/types.rs` + `src/lib.rs` (Rust):** `BridgeAction::Discoverable`,
`BridgeRequest.pin`; rama `discoverable` (listado) y `get` usernameless
(`credential_id` + `pin` → firma; sin `credential_id` → `SELECTION_REQUIRED`);
`create` marca `discoverable` desde `residentKey`.

**Extensión vanilla JS MV3:** `inject.js` (hook allowCredentials vacío / conditional
mediation), `content.js` (PinPrompt + CredentialPicker en Shadow DOM, a11y, 3 intentos),
`background.js` (`ALLOWED_ACTIONS += ["discoverable"]`), `manifest.json` (permisos mínimos,
iconos), script de empaquetado sin dependencias.

### Out of Scope

- TPM2 sealed storage (feature opcional `tpm`, se difiere).
- Cambios en el daemon immurok / PAM (`FP:VERIFY` sobre `pam.sock` ya cubierto en Fase 1).
- MFA combinado (passkey + password); sincronización cloud; UI de cambio/recuperación de PIN.

## Impact

| Archivo | Cambio |
|---|---|
| `src/crypto/mod.rs`, `src/crypto/age_wrapper.rs` | (nuevo) cifrado age + Argon2id |
| `src/storage/sqlite.rs` | esquema v2, migración, discoverable, open_encrypted |
| `src/webauthn/types.rs` | `BridgeAction::Discoverable`, `BridgeRequest.pin` |
| `src/lib.rs` | dispatch `discoverable`, `get` usernameless |
| `src/error.rs` | `InvalidPin`, `DecryptionFailed`, `SELECTION_REQUIRED` |
| `Cargo.toml` | `age`, `argon2`, `zeroize`, `rand` |
| `extension/inject.js` | hook usernameless / conditional mediation |
| `extension/content.js` | PinPrompt + CredentialPicker (Shadow DOM) |
| `extension/background.js` | acción `discoverable`, reenvío con pin |
| `extension/manifest.json` | permisos mínimos, iconos, versión coordinada |
| `extension/scripts/package.mjs` | (nuevo) zip reproducible Chrome/AMO |

### Tests

- Unit Rust: `crypto` (derivación, round-trip, PIN erróneo, tamper, zeroize), `storage`
  (migración idempotente, discoverable, tamper), `bridge` (discoverable, usernameless).
- Integración Rust: `tests/e2e_usernameless.rs`, `tests/e2e_pin_rotation.rs`.
- Extensión: `node --test extension/test/unit` (background, content, inject) + validación de build.

### Breaking Changes

- Esquema SQLite v2 con migración automática al primer arranque (requiere PIN).
- Protocolo Native Messaging: nueva acción `discoverable` y `get` con `pin` (retrocompatible:
  `create`/`get` de Fase 1 siguen válidos).
- Extensión: reinstalación (cambios de manifiesto/permisos).
