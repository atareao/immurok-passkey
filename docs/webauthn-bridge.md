# Puente WebAuthn/Passkey para immurok

## Qué es y qué problema resuelve

`immurok-passkey` expone el autenticador biométrico BLE immurok como passkey
WebAuthn en navegadores de escritorio Linux, sin emular un dispositivo HID.

El daemon de immurok ya sabe verificar una huella contra su sensor BLE y lo hace
a petición de un cliente local (`FP:VERIFY`). Este proyecto añade la capa
WebAuthn: genera y guarda pares de claves P-256 por credencial, construye los
artefactos que espera el Relying Party (`authData`, `attestationObject`,
`clientDataJSON`, firma DER) y solo firma después de una verificación
biométrica fresca.

## Ficheros implicados

| Fichero | Responsabilidad |
|---|---|
| `src/lib.rs` | API de la librería y bucle del host de Native Messaging. |
| `src/main.rs` | Punto de entrada: subcomando o modo host, logging a stderr. |
| `src/error.rs` | Enum `Error`, códigos de wire estables y mensajes públicos. |
| `src/config.rs` | Carga de TOML, precedencias, allowlists y política `origin`↔`rpId`. |
| `src/ipc/native_msg.rs` | Framing `u32` nativo + JSON UTF-8, límite 1 MiB. |
| `src/ipc/immurok.rs` | Cliente del daemon: `FP:VERIFY`, timeout y mapeo de respuestas. |
| `src/storage/mod.rs` | Reexporta el almacén de credenciales. |
| `src/storage/sqlite.rs` | Esquema, permisos, CRUD, contador atómico y `revoke` por prefijo. |
| `src/webauthn/types.rs` | DTOs serde de petición/respuesta y base64url estricto. |
| `src/webauthn/crypto.rs` | Clave P-256, `credential_id`, COSE_Key y PKCS#8. |
| `src/webauthn/attestation.rs` | `authData`, `attestationObject` y `clientDataJSON` de registro. |
| `src/webauthn/assertion.rs` | `authData` de 37 bytes y payload de firma. |
| `src/webauthn/flow.rs` | Casos de uso `create` y `get` con `Verifier` inyectable. |
| `src/cli/mod.rs` | Salida de `list`/`revoke` por un writer inyectable. |
| `src/cli/install.rs` | Manifiestos de Native Messaging por navegador. |
| `extension/manifest.json` | MV3 único: `service_worker` + `scripts`, `world` por script. |
| `extension/inject.js` | Hook de `navigator.credentials` en el mundo MAIN. |
| `extension/content.js` | Puente ISOLATED: valida, reescribe `origin` y aplica rate limit. |
| `extension/background.js` | `sendNativeMessage` y correlación por `id`. |
| `extension/test/harness.html` | Banco de pruebas manual en `http://localhost`. |
| `tests/*.rs` | Suites de integración (ver sección Pruebas). |
| `justfile` | Recetas `fmt`, `lint`, `test`, `check`, `build`, `install`, `ext-check`. |
| `.github/workflows/ci.yml` | CI de Rust y de la extensión. |

## Cómo funciona

Registro (`create`):

```mermaid
sequenceDiagram
  autonumber
  participant P as Pagina (MAIN)
  participant C as content.js (ISOLATED)
  participant B as background.js
  participant H as Host nativo
  participant D as daemon immurok
  participant S as SQLite

  P->>C: postMessage {source:"immurok-page", payload}
  C->>C: valida source/origin, reescribe origin, rate limit
  C->>B: chrome.runtime.sendMessage(payload)
  B->>H: sendNativeMessage (u32 + JSON)
  H->>H: valida JSON, allowlists, origin↔rpId, longitudes
  H->>S: SELECT credenciales excluidas
  H->>D: FP:VERIFY
  D-->>H: OK:MATCH
  H->>H: genera clave P-256 y credential_id (32 B)
  H->>S: INSERT (sign_count = 1)
  H-->>B: respuesta OK (u32 + JSON)
  B-->>C: respuesta
  C-->>P: postMessage {source:"immurok-ext"}
  P->>P: PublicKeyCredential reconstruida
```

Autenticación (`get`):

```mermaid
sequenceDiagram
  autonumber
  participant P as Pagina (MAIN)
  participant C as content.js (ISOLATED)
  participant B as background.js
  participant H as Host nativo
  participant D as daemon immurok
  participant S as SQLite

  P->>C: postMessage {source:"immurok-page", payload}
  C->>B: sendMessage (origin reescrito)
  B->>H: sendNativeMessage (u32 + JSON)
  H->>S: SELECT por rpId y allowCredentials
  alt sin coincidencias
    H-->>B: NOT_ALLOWED
    B-->>P: fallback al autenticador nativo
  else credencial encontrada
    H->>D: FP:VERIFY
    D-->>H: OK:MATCH
    H->>S: UPDATE sign_count = sign_count + 1 RETURNING
    H->>H: firma authData || SHA-256(clientDataJSON)
    H-->>B: respuesta OK
    B-->>P: PublicKeyCredential reconstruida
  end
```

El host se ejecuta como el usuario de la sesión y habla con el daemon por
`/run/immurok/pam.sock`: una conexión por operación, petición `FP:VERIFY\n` y una
línea de respuesta (`OK:MATCH`, `OK:NO_MATCH`, `DENY:*`, `ERROR:*`). El gate BLE
del daemon es de 30 s; el timeout del cliente es 40 s por defecto.

## Contrato con el host

Transporte: Native Messaging, host `es.atareao.immurok.passkey`. Cada mensaje es
un `u32` en endianness nativa con la longitud del JSON UTF-8 que sigue. Límite
1 048 576 bytes. stdout solo lleva frames; los logs van a stderr.

Petición `create`:

```json
{
  "id": "3f1c0a52-...",
  "action": "create",
  "origin": "https://auth.example.es",
  "rp": { "id": "auth.example.es", "name": "Pocket ID" },
  "user": { "id": "b64url", "name": "lorenzo", "displayName": "Lorenzo" },
  "challenge": "b64url",
  "excludeCredentials": [{ "type": "public-key", "id": "b64url" }]
}
```

Petición `get`:

```json
{
  "id": "3f1c0a52-...",
  "action": "get",
  "origin": "https://auth.example.es",
  "rpId": "auth.example.es",
  "challenge": "b64url",
  "allowCredentials": [{ "type": "public-key", "id": "b64url" }]
}
```

Respuesta correcta:

```json
{
  "id": "3f1c0a52-...",
  "ok": true,
  "credentialId": "b64url",
  "rawId": "b64url",
  "type": "public-key",
  "response": {
    "clientDataJSON": "b64url",
    "attestationObject": "b64url",
    "authenticatorData": "b64url",
    "signature": "b64url",
    "userHandle": "b64url",
    "publicKey": "b64url (SPKI DER)",
    "publicKeyAlgorithm": -7
  },
  "error": null
}
```

En `create` se envían `attestationObject`, `authenticatorData`, `publicKey` y
`publicKeyAlgorithm`; en `get`, `authenticatorData`, `signature` y `userHandle`.
Los campos no aplicables se omiten.

Respuesta con error:

```json
{ "id": "3f1c0a52-...", "ok": false, "error": { "code": "USER_VERIFICATION_FAILED", "message": "..." } }
```

| Código | Condición | Fallback en la extensión |
|---|---|---|
| `INVALID_REQUEST` | JSON o esquema inválido, límites excedidos | Sí |
| `UNSUPPORTED_ACTION` | `action` desconocida | Sí |
| `ORIGIN_NOT_ALLOWED` | Origen o `rpId` fuera de allowlist, o no emparejados | Sí |
| `INVALID_STATE` | Credencial excluida ya registrada | Sí (fallback nativo; immurok no persiste nada) |
| `NOT_ALLOWED` | Sin credencial, o `allowCredentials` vacío con 0 o ≥2 credenciales del RP | Sí |
| `USER_VERIFICATION_FAILED` | `OK:NO_MATCH` | Sí |
| `DAEMON_UNAVAILABLE` | Socket ausente, permiso denegado, `DENY:*`, `ERROR:*` | Sí |
| `VERIFY_TIMEOUT` | Sin respuesta en `verify_timeout_secs` | Sí |
| `STORAGE_ERROR` | SQLite corrupto, escritura fallida, contador al máximo | Sí |
| `CRYPTO_ERROR` | Clave o firma inválida | Sí |
| `HOST_INTERNAL` | Cualquier otro fallo interno | Sí |

La extensión aplica fallback (ejecuta el método original del navegador) en todos
los casos de `ok: false`, **incluido `INVALID_STATE`**. `INVALID_STATE` (guard de
`excludeCredentials` del host) no persiste credencial, así que el fallback
permite que otro autenticador registre una passkey de respaldo sin crear
duplicados de immurok. Se mantienen **sin fallback** por seguridad:
reconstrucción fallida tras `ok: true` en `create` (se rechaza con
`UnknownError`), `BRIDGE_TIMEOUT` en `create`, `UNLOCK_UNAVAILABLE`,
`CANCELLED` e `INVALID_PIN`.

## Modelo de datos

```sql
CREATE TABLE IF NOT EXISTS credentials (
    credential_id   BLOB PRIMARY KEY NOT NULL,
    rp_id           TEXT NOT NULL,
    rp_name         TEXT NOT NULL,
    user_id         BLOB NOT NULL,
    user_name       TEXT NOT NULL,
    private_key_der BLOB NOT NULL,
    sign_count      INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL,
    last_used_at    TEXT
);
CREATE INDEX IF NOT EXISTS idx_credentials_rp_id ON credentials (rp_id);
```

- `private_key_der`: PKCS#8 DER de la clave P-256.
- `sign_count`: 1 tras el registro; se incrementa antes de cada firma.
- `last_used_at`: ISO-8601, se actualiza junto al contador.
- Selección en `get`: credencial más recientemente usada del `rpId` dentro de
  `allowCredentials` (`last_used_at DESC NULLS LAST, created_at DESC`).
- Ruta: `IMMUROK_PASSKEY_DATA_DIR/credentials.db` >
  `$XDG_DATA_HOME/immurok-passkey/credentials.db` >
  `~/.local/share/immurok-passkey/credentials.db`.
- Permisos: directorio `0700`; el fichero se crea `0600` con `OpenOptions::mode`
  y se reafirma tras abrir.

## Configuración

| Clave | Default | Validación |
|---|---|---|
| `socket_path` | `/run/immurok/pam.sock` | `IMMUROK_SOCKET` tiene prioridad. |
| `verify_timeout_secs` | `40` | `< 35` es error de configuración (`HOST_INTERNAL`). |
| `allowed_rp_ids` | `[]` | Comparación exacta; lista vacía rechaza todo. |
| `require_uv_on_register` | `true` | En `get` la UV es siempre obligatoria. |
| `allowed_extension_origins` | `[]` | Vacía = no valida el ID de extensión. Admite `chrome-extension://<id>/` con o sin barra final e ID de Firefox. |

Política de origen: `https://` con el mismo host que `rpId`, puerto por defecto
(o 443), sin userinfo, path, query ni fragment. Excepción de desarrollo:
`http://localhost:<puerto>`, `http://127.0.0.1:<puerto>` y `http://[::1]:<puerto>`
cuando `rpId` es ese mismo host local. Subdominios y `http` remoto se rechazan.

Rutas de configuración: `IMMUROK_PASSKEY_CONFIG` >
`$XDG_CONFIG_HOME/immurok-passkey/config.toml` > `~/.config/immurok-passkey/config.toml`.

Límites de entrada: frame 1 MiB, `challenge` ≤ 1024 bytes, `user.id` ≤ 64 bytes,
`rp.name`/`user.name`/`user.displayName` ≤ 256 bytes, respuesta del daemon ≤ 64 KiB.

## Cómo habilitar y desplegar

1. Compila: `cargo build --release`.
2. Instala los manifiestos:
   `./target/release/immurok-passkey install --extension-id <ID>` y, si usas
   Firefox, `install --firefox-extension-id immurok-passkey@atareao.es`.
3. Carga `extension/` como extensión desempaquetada (Chromium) o temporal
   (Firefox). El ID queda fijado por el campo `key` del manifest
   (`lfhdmodkilbeaflbeknkkgcjneenllhk`) y **no cambia** aunque muevas la
   carpeta; usa ese ID en `install --extension-id` y en
   `allowed_extension_origins`.
4. Reinicia el navegador para que relea los manifiestos de Native Messaging.
5. Configura `allowed_rp_ids` con el dominio del RP antes de probar.
6. Comprueba el registro con `immurok-passkey list` tras el primer registro.

Para desarrollo local: `python3 -m http.server 8000 --directory extension/test`
y abre `http://localhost:8000/harness.html` con `"localhost"` en la allowlist.

## Decisiones

| ID | Decisión |
|---|---|
| D1 | Socket real del daemon `/run/immurok/pam.sock`; `agent.sock` está reservado al agente SSH. |
| D2 | Protocolo de texto `FP:VERIFY`, una conexión por verificación. |
| D3 | Timeout de 40 s (mínimo 35) para cubrir el gate BLE de 30 s; la extensión espera 60 s. |
| D4 | Librería con toda la lógica y `main.rs` fino. |
| D5 | COSE_Key con encoder manual determinista; `attestationObject` con `ciborium`. |
| D6 | Clave privada en PKCS#8 DER; `credential_id` de 32 bytes con `OsRng`. |
| D7 | Error de wire `{code, message}` y fallback por código, incluido `INVALID_STATE` (no persiste credencial). |
| D8 | Un único manifest MV3 (`service_worker` + `scripts`) para Chrome ≥121 y Firefox ≥128. |
| D9 | La extensión reconstruye la credencial con prototipos capturados al arrancar. |
| D10 | Defensa en profundidad: allowlist, `origin`↔`rpId`, permisos, errores públicos. |
| D11 | Flujos `create`/`get` con exclusión antes de UV y UV obligatoria en `get`. |
| D12 | Mapeo estable de errores a códigos y decisión de fallback. |
| D13 | UV veraz en `authData` y límites de entrada antes de criptografía o disco. |
| D14 | Usernameless con una sola credencial: se selecciona si es única; con 0 o varias, `NOT_ALLOWED`. |
| D15 | El ID de la extensión se fija con el campo `key` del manifest (`lfhdmodkilbeaflbeknkkgcjneenllhk`), para que no dependa de la ruta de instalación ni provoque rechazos del manifiesto Native Messaging. |

Detalle completo en `PLAN.md` y en `openspec/changes/immurok-passkey-bridge/design.md`.

## Pruebas

| Suite | Cobertura |
|---|---|
| `src/**` (`#[cfg(test)]`) | Framing, configuración y política de origen, cliente del daemon con socket mock, COSE/claves/firmas, `authData`, atestación, aserción, validaciones del flujo. |
| `tests/host_loop.rs` | Bucle del host sobre stdin/stdout en memoria: framing, acciones, errores. |
| `tests/host_binary.rs` | Binario real: argumentos, EOF y salida limpia. |
| `tests/host_e2e.rs` | Binario + daemon mock + frames `create`/`get` completos. |
| `tests/storage.rs` | Esquema, permisos, duplicados, orden de selección, contadores y `revoke`. |
| `tests/flow.rs` | `create`/`get` con `MockVerifier`: UV, exclusión, límites, firma verificada con clave independiente. |
| `tests/webauthn_artifacts.rs` | Layout de `authData`, CBOR de atestación y `clientDataJSON` byte a byte. |
| `tests/cli.rs` | `install` idempotente, manifiestos, ID inválido, `list` y `revoke` con `HOME` temporal. |

```bash
just test        # cargo test --all
just check       # fmt-check + clippy -D warnings + test
just ext-check   # node --check + jq
```

CI: `.github/workflows/ci.yml` ejecuta los mismos comandos en cada PR y push a
`main`/`development`.

## Limitaciones y follow-ups

- Usernameless solo con una credencial por RP: `allowCredentials` vacío se resuelve
  si el `rpId` tiene exactamente una credencial; con varias se devuelve `NOT_ALLOWED`
  y el sitio usa el autenticador del navegador. Las credenciales residentes completas
  quedan para la fase 2.
- Claves privadas sin cifrar en reposo; el cifrado (passphrase o clave del
  llavero) queda para la fase 2.
- Solo frame superior; WebAuthn en iframes no se intercepta.
- La extensión se inyecta en todas las webs `https`: cada intento de un RP no
  configurado lanza un proceso nativo antes del fallback. Hay rate limit de 12
  peticiones por minuto y documento.
- `getTransports()` devuelve `[]`; no hay transporte WebAuthn estándar para BLE.
- Sin iconos ni publicación en tiendas; sin Windows ni macOS.
- El harness no cubre `[::1]` porque los match patterns de Chrome no admiten
  literales IPv6 entre corchetes.
