# PLAN — immurok-passkey

> Puente WebAuthn/Passkey (Native Messaging) para el autenticador biométrico BLE **immurok** en Linux, sin emulación HID.

| Campo | Valor |
|---|---|
| Issue | [atareao/immurok-passkey#1](https://github.com/atareao/immurok-passkey/issues/1) |
| Rama | `feature/001-webauthn-bridge` (desde `development`) |
| Change OpenSpec | `openspec/changes/immurok-passkey-bridge/` |
| Estado | **COMPLETADO — E2E verificado en Brave Origin + Firefox harness** |
| Fecha | 2026-12-05 |

## 1. Objetivo

Permitir registro y login sin contraseña (WebAuthn/Passkeys) en Pocket ID y otros RP FIDO2 desde estaciones Linux, usando la huella del dispositivo **immurok** por BLE, sin emular un autenticador HID ni tocar `/dev/uhid`.

**Criterio de éxito:** en Pocket ID, *Settings → Passkeys → Add Passkey* crea una credencial en SQLite tras una huella correcta, y un login posterior firma el reto con una nueva huella. Si el dispositivo no está, la huella falla o el daemon no responde, el navegador sigue funcionando con su autenticador nativo (fallback transparente).

## 2. Arquitectura

```text
┌──────────────────────────┐   window.postMessage    ┌──────────────────────────┐
│ Pocket ID (MAIN world)   │ ◄─────────────────────► │ content.js (ISOLATED)    │
│ inject.js: hook          │                         └────────────┬─────────────┘
│ navigator.credentials    │                                      │ runtime.sendMessage
└──────────────────────────┘                                      ▼
┌──────────────────────────┐   Unix socket           ┌──────────────────────────┐
│ immurok-daemon           │ ◄─────────────────────► │ background.js            │
│ /run/immurok/pam.sock    │   FP:VERIFY             │ sendNativeMessage        │
└────────────▲─────────────┘                         └────────────┬─────────────┘
             │                                                    │ stdio (4B len + JSON)
             │           ┌──────────────────────────┐             ▼
             └───────────┤ immurok-passkey (Rust)   │ ◄───────────┘
                         │ WebAuthn · P-256 · SQLite│
                         └──────────────────────────┘
```

### 2.1. Mapa de módulos

| Ruta | Responsabilidad |
|---|---|
| `src/lib.rs` | Raíz de librería; reexporta módulos y expone `run_host()` / `run_cli()` para tests de integración. |
| `src/main.rs` | Entrada fina: detecta subcomando clap o modo host; inicializa `tracing` a **stderr**. |
| `src/config.rs` | `Config`: precedencia entorno > config.toml > defaults; validación de timeouts y RPs. |
| `src/error.rs` | `Error` (thiserror) y códigos de wire (`INVALID_REQUEST`, `INVALID_STATE`, …). |
| `src/ipc/native_msg.rs` | Framing `u32` nativo + JSON, límite 1 MiB, lectura/escritura sin `println!`. |
| `src/ipc/immurok.rs` | `DaemonClient`: Unix socket, `FP:VERIFY`, parseo de respuestas, timeout. |
| `src/webauthn/types.rs` | DTOs `NativeRequest`, `NativeResponse`, `CreateRequest`, `GetRequest` y helpers base64url. |
| `src/webauthn/crypto.rs` | P-256/ES256, `credential_id` aleatorio, COSE_Key, PKCS#8, firma DER. |
| `src/webauthn/attestation.rs` | `authData` atestado, `attestationObject` CBOR `none`, `clientDataJSON` de create. |
| `src/webauthn/assertion.rs` | `authData` de 37 bytes, `clientDataJSON` de get y payload firmado. |
| `src/webauthn/flow.rs` | Casos de uso `create`/`get`, exclusión, UV, selección de credencial y respuesta. |
| `src/storage/sqlite.rs` | Esquema, permisos 0700/0600, inserción, búsqueda, contador atómico, listado y revoke. |
| `src/cli/mod.rs` | Subcomandos `list` y `revoke`. |
| `src/cli/install.rs` | Manifiestos NativeMessagingHosts para Chromium/Chrome/Brave/Vivaldi/Firefox. |
| `extension/` | `manifest.json`, `inject.js`, `content.js`, `background.js`, `icons/`. |
| `justfile` | `fmt`, `lint`, `test`, `check`, `build`, `install`, `ext-check`. |
| `docs/webauthn-bridge.md` | Documentación de la feature (flujo, configuración, despliegue, límites). |

## 3. Decisiones y desviaciones respecto a la especificación

| # | Especificación original | Decisión | Motivo |
|---|---|---|---|
| D1 | Socket `/run/immurok/daemon.sock` y `/run/immurok/immurok.sock` | `/run/immurok/pam.sock`; override `IMMUROK_SOCKET` y `config.socket_path` | Verificado en `immurok/app-linux-rs`: `paths::pam_socket()`; los sockets reales son `pam.sock` y `agent.sock`. |
| D2 | Protocolo JSON hipotético hacia el daemon | Texto: `FP:VERIFY\n` → `OK:MATCH` / `OK:NO_MATCH` | `crates/immurok-common/src/socket_proto.rs` y `crates/immurok-client/src/fingerprint.rs`. |
| D3 | `verify_timeout_secs = 20` | 40 s por defecto; mínimo aceptado 35 s | El gate BLE del daemon es de 30 s y el cliente oficial usa `GATE_TIMEOUT = 40 s`; 20 s abortaría verificaciones válidas. |
| D4 | Timeout de la extensión 25 s | 60 s | Debe cubrir el gate de 40 s más el arranque del host y la escritura en disco. |
| D5 | Solo `src/main.rs` | `src/lib.rs` + `main.rs` fino | Permite tests de integración contra la librería y evita duplicar lógica en tests. |
| D6 | `error` como string o `null` | `error: { code, message }` | La extensión decide el fallback por código estable, no por texto. |
| D7 | Manifest con `background.service_worker` y `background.scripts` | Se mantiene un único manifest con ambas claves | Válido en Chrome ≥121 (ignora `scripts` en MV3) y Firefox ≥121 (usa `scripts`); `world: MAIN` soportado desde Firefox 128. Verificado en MDN. |
| D8 | COSE con `ciborium` | Encoder CBOR canónico manual para el `COSE_Key`; `ciborium` solo para `attestationObject` | Control byte a byte del mapa COSE y tests deterministas; menos acoplamiento al modelo `Value`. |
| D9 | `private_key_der` | PKCS#8 DER (`to_pkcs8_der`) | `p256` expone PKCS#8 y SEC1; PKCS#8 es autodescriptivo y estable entre versiones. |
| D10 | Dependencias sin `url` | Añadir `url = "2"` | Comparación estricta de esquema, host, puerto y userinfo en origin y `rpId`. |
| D11 | `revoke <credential_id_prefix>` en base64url | Prefijo **hex** del `credential_id`, case-insensitive | Evita ambigüedades de padding/encoding en la CLI; se muestra así en `list`. |
| D12 | Sin validación del argumento del navegador | `allowed_extension_origins` opcional (vacío = confiar en el manifiesto) | Defensa en profundidad: Chrome pasa `chrome-extension://<id>/` y Firefox el ID de la extensión. |
| D13 | Estructura sin `flow.rs` | Añadir `src/webauthn/flow.rs` | Mantiene `types/crypto/attestation/assertion` puros y testeables; el caso de uso orquesta UV, storage y respuesta. |

### 3.1. Configuración efectiva

```toml
# ~/.config/immurok-passkey/config.toml
socket_path = "/run/immurok/pam.sock"

# Debe ser > 30 (gate BLE del daemon). Mínimo validado: 35.
verify_timeout_secs = 40

# Sin entradas, el host rechaza toda petición con ORIGIN_NOT_ALLOWED.
allowed_rp_ids = ["auth.tudominio.es"]

require_uv_on_register = true

# Opcional, defensa en profundidad. Vacío = confiar en el manifiesto nativo.
# allowed_extension_origins = ["chrome-extension://abcdefghijklmnop/", "immurok-passkey@atareao.es"]
```

Precedencia de rutas: `IMMUROK_PASSKEY_CONFIG` > `$XDG_CONFIG_HOME/immurok-passkey/config.toml` > `~/.config/immurok-passkey/config.toml`. Datos: `IMMUROK_PASSKEY_DATA_DIR` > `$XDG_DATA_HOME/immurok-passkey` > `~/.local/share/immurok-passkey`.

## 4. Contratos

### 4.1. Host nativo

- **Registro:** `{ id, action: "create", origin, rp: { id, name }, user: { id, name, displayName }, challenge, excludeCredentials: [] }`
- **Login:** `{ id, action: "get", origin, rpId, challenge, allowCredentials: [] }`
- `challenge` y los IDs viajan en base64url **sin padding**; el reto se valida al decodificar pero se reemite **byte a byte** en `clientDataJSON`.
- **Respuesta OK:** `{ id, ok: true, credentialId, rawId, type: "public-key", response: { clientDataJSON, attestationObject|authenticatorData, signature?, userHandle?, publicKey?, publicKeyAlgorithm? }, error: null }`.
- **Respuesta KO:** `{ id, ok: false, error: { code, message } }`.
- Códigos: `INVALID_REQUEST`, `UNSUPPORTED_ACTION`, `ORIGIN_NOT_ALLOWED`, `INVALID_STATE`, `NOT_ALLOWED`, `USER_VERIFICATION_FAILED`, `DAEMON_UNAVAILABLE`, `VERIFY_TIMEOUT`, `STORAGE_ERROR`, `CRYPTO_ERROR`, `HOST_INTERNAL`.
- **Fallback** en la extensión para todos los códigos salvo `INVALID_STATE` (se propaga como `DOMException` para no duplicar credenciales).

### 4.2. Daemon

- Socket Unix de texto, una petición por conexión, línea terminada en `\n`, respuesta una línea, máximo 64 KiB.
- `FP:VERIFY` → `OK:MATCH` | `OK:NO_MATCH` | `DENY:*` | `ERROR:*`.
- `OK:NO_MATCH` → `USER_VERIFICATION_FAILED`; `ERROR:*` → `DAEMON_UNAVAILABLE`; timeout → `VERIFY_TIMEOUT`; reset/permiso → `DAEMON_UNAVAILABLE`.
- Nunca se cachea una verificación: cada firma exige un `MATCH` nuevo.

### 4.3. SQLite

Base en `~/.local/share/immurok-passkey/credentials.db`, directorio `0700` y fichero `0600`. Esquema e índice los de la especificación, con `credential_id BLOB PRIMARY KEY`, `sign_count INTEGER NOT NULL DEFAULT 0` y `last_used_at TEXT`. Alta con `sign_count = 1`; incremento atómico `UPDATE … RETURNING sign_count` antes de firmar.

## 5. Hitos

| Hito | Entregable | Criterio de cierre |
|---|---|---|
| **M0 Bootstrap** | Crate lib+bin, dependencias, `justfile`, `.gitignore`, CI | `cargo check`, `cargo fmt --check` y `cargo clippy -D warnings` limpios. |
| **M1 Config y política de origen** | `config.rs`, validación origin↔rpId y allowlist | Tests de defaults, precedencia, mínimo de timeout, https/localhost y RP no permitido en verde. |
| **M2 Native Messaging** | `native_msg.rs` + bucle host | Tests de round-trip, vacío, >1 MiB, truncado y EOF; test de integración que lanza el binario. |
| **M3 Cliente del daemon** | `immurok.rs` | Mock `UnixListener`: MATCH, NO_MATCH, `ERROR`, timeout, socket ausente y respuesta basura. |
| **M4 Cripto y WebAuthn** | `crypto.rs`, `attestation.rs`, `assertion.rs` | COSE decodificable y firma DER verificada con la clave pública extraída del COSE; `authData` con offsets exactos. |
| **M5 Storage y flujos** | `sqlite.rs`, `flow.rs` | Create/get end-to-end contra daemon mock; exclusión, UV, contador atómico y permisos. |
| **M6 CLI** | `install`, `list`, `revoke` | Manifiestos correctos en `HOME` temporal; listado y revoke con prefijo único/ambiguo. |
| **M7 Extensión y E2E manual** | `extension/`, README, `docs/webauthn-bridge.md` | Extensión carga en Chromium y Firefox; registro y login reales en Pocket ID con huella. |

El detalle TDD (RED → GREEN → REFACTOR) está en `openspec/changes/immurok-passkey-bridge/tasks.md`.

## 6. Verificación

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --all
node --check extension/inject.js
node --check extension/content.js
node --check extension/background.js
jq -e . extension/manifest.json
```

Prueba manual E2E:

1. `cargo build --release` y `target/release/immurok-passkey install --extension-id <ID>`.
2. Cargar `extension/` como extensión desempaquetada; copiar el ID real y reinstalar el manifiesto.
3. Configurar `allowed_rp_ids` con el `rpId` de Pocket ID y `require_uv_on_register = true`.
4. Pocket ID → *Settings → Passkeys → Add Passkey*: debe pedir huella y crear fila visible en `immurok-passkey list`.
5. Cerrar sesión y volver a entrar: nueva huella, firma válida y `sign_count` incrementado.
6. Apagar el dispositivo o rechazar la huella: el navegador debe caer al autenticador nativo.
7. Repetir en Firefox con el manifiesto de `~/.mozilla/native-messaging-hosts/`.

## 7. Riesgos y mitigaciones

| Riesgo | Impacto | Mitigación |
|---|---|---|
| Pocket ID usa flujo *usernameless* (allowCredentials vacío) | Sin login si no se selecciona credencial | D14: con una única credencial del `rpId` se selecciona y se devuelve `userHandle`; con varias, fallback documentado. |
| El gate BLE tarda más que el timeout | Falsos `VERIFY_TIMEOUT` | Default 40 s y validación de mínimo 35 s; la extensión espera 60 s. |
| El daemon rechaza al uid sin sesión logind | `DAEMON_UNAVAILABLE` | Requisito documentado: host lanzado desde sesión gráfica activa; mensaje claro en `stderr`. |
| Reconstrucción de `PublicKeyCredential` incompleta | Webs que inspeccionan la credencial fallan | Implementar `rawId`, `response.*`, `getClientExtensionResults`, `toJSON`, `getPublicKey`, `getAuthenticatorData`, `getPublicKeyAlgorithm` y `getTransports`. |
| `challenge` re-codificado cambia bytes | Verificación del RP falla | Eco literal de la cadena recibida; test que compara `clientDataJSON` byte a byte. |
| Claves privadas en claro (fase 1) | Robo local con acceso al fichero | Directorio `0700` + fichero `0600`; cifrado en reposo planificado como fase 2. |
| Extensión desempaquetada con ID variable | Manifiesto nativo inválido | `install --extension-id` documentado; error claro si el ID no tiene el formato esperado. |

## 8. Fuera de alcance

- Emulación HID/`uhid` y soporte de tarjetas NFC.
- Credenciales residentes (discoverable) y flujo usernameless.
- Cifrado en reposo de `private_key_der` (fase 2).
- Publicación en Chrome Web Store / AMO.
- Windows y macOS.

## 9. Puerta de aprobación

No se escribe código de producción hasta que el usuario apruebe este plan y el change `immurok-passkey-bridge`. Tras la aprobación se ejecuta TDD estricto: tests en rojo primero, implementación mínima después y refactor con `clippy -D warnings`.
