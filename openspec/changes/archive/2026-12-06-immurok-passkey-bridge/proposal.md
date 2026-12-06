# Proposal

## Why

Pocket ID y otros proveedores OIDC FIDO2 exigen un autenticador WebAuthn. En Linux, el dispositivo immurok ya ofrece verificación de huella por BLE para `sudo`, polkit y desbloqueo, pero no puede usarse como Passkey. Emular un dispositivo HID requeriría acceso a `/dev/uhid` y ampliaría innecesariamente la superficie de ataque.

Este change construye un puente **WebExtension + Native Messaging** que reutiliza la verificación biométrica existente del daemon `immurok` y mantiene las claves privadas en el espacio de usuario, sin privilegios de kernel ni emulación de hardware.

## What Changes

- Nuevo binario Rust `immurok-passkey` con dos modos: host Native Messaging por `stdin`/`stdout` y CLI (`install`, `list`, `revoke`).
- Generación y firma WebAuthn ES256 (P-256) con `authData`, `attestationObject` CBOR `none` y `clientDataJSON` compatibles con navegadores.
- Persistencia local de credenciales y contadores en SQLite con permisos `0700`/`0600`.
- Cliente del daemon real `immurok`: socket Unix `/run/immurok/pam.sock`, comando de texto `FP:VERIFY` y respuestas `OK:MATCH` / `OK:NO_MATCH`.
- Extensión Manifest V3 para Chromium y Firefox que intercepta `navigator.credentials.create/get` en el mundo MAIN, media en el mundo ISOLATED y delega en el host nativo, con fallback transparente al autenticador del navegador.
- Registro automático de manifiestos `NativeMessagingHosts` para Chromium, Chrome, Brave, Vivaldi y Firefox.

## Capabilities

### New Capabilities

- `native-messaging`: framing `u32` nativo + JSON, límites de tamaño, ciclo de vida del host y validación de peticiones.
- `origin-policy`: allowlist de Relying Parties, vinculación estricta `origin`↔`rpId` y validación opcional del llamador.
- `webauthn-registration`: flujo `navigator.credentials.create` con exclusión de credenciales, COSE_Key ES256, `authData` atestado y CBOR `none`.
- `webauthn-assertion`: flujo `navigator.credentials.get` con selección de credencial, UV obligatoria, contador monotónico y firma DER.
- `credential-store`: esquema SQLite, permisos, unicidad, incremento atómico del contador y operaciones de inspección/revocación.
- `daemon-client`: resolución del socket, protocolo `FP:VERIFY`, timeouts y mapeo de fallos del daemon.
- `browser-extension`: interceptación en el mundo MAIN, puente ISOLATED, reconstrucción de `PublicKeyCredential`, fallback y manifest MV3.
- `cli-install`: instalación idempotente de manifiestos nativos, listado y revocación de credenciales.

### Modified Capabilities

- Ninguna: el repositorio no tiene especificaciones previas.

## Impact

- **Código nuevo:** crate Rust, extensión WebExtension, `justfile`, documentación.
- **Dependencias:** `tokio`, `serde`, `serde_json`, `ciborium`, `p256`, `sha2`, `rand`, `base64`, `rusqlite`, `clap`, `toml`, `dirs`, `thiserror`, `tracing`, `url`; `tempfile` como dependencia de test.
- **Sistemas externos:** daemon `immurok` (socket `pam.sock`) y navegadores Chromium/Firefox.
- **Datos del usuario:** `~/.local/share/immurok-passkey/credentials.db` y `~/.config/immurok-passkey/config.toml`.
- **Seguridad:** no se accede a `/dev/uhid`; las claves privadas nunca salen del host nativo ni se exponen a la página.
- **Compatibilidad:** Linux únicamente; Chrome/Chromium ≥121 y Firefox ≥128 para el manifest MV3 compartido.
