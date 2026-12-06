# Design

## Context

El repositorio está vacío (solo un `Cargo.toml` y un `main.rs` de saludo). La especificación del usuario describe la arquitectura, pero su protocolo hacia el daemon no coincide con la implementación real de immurok. Se verificó el código público `immurok/app-linux-rs`:

- `crates/immurok-common/src/paths.rs`: el socket de PAM/CLI es `runtime_dir().join("pam.sock")`, con override `IMMUROK_SOCKET`.
- `crates/immurok-common/src/socket_proto.rs`: protocolo de texto por líneas, una petición por conexión; `FP:VERIFY` es un comando válido.
- `crates/immurok-client/src/fingerprint.rs`: `FP:VERIFY` responde `OK:MATCH` o `OK:NO_MATCH` y usa un timeout de 40 s.
- `crates/immurok-common/src/protocol.rs`: el gate BLE de huella es de 30 s.

El host nativo se ejecuta como el usuario de la sesión; el daemon autoriza operaciones de gestión a uids con sesión logind activa o al owner registrado. Esto condiciona los mensajes de error y el fallback.

## Goals / Non-Goals

**Goals:**

- Registro y login WebAuthn ES256 verificables por un RP estándar (Pocket ID).
- Verificación biométrica fresca en cada firma, sin caché.
- Fallback transparente al autenticador nativo ante cualquier fallo recuperable.
- Persistencia local íntegra, con contador monotónico y permisos restrictivos.
- Instalación reproducible en Chromium, Chrome, Brave, Vivaldi y Firefox.
- Código testeable sin navegador ni dispositivo físico mediante mocks.

**Non-Goals:**

- Emulación HID/`uhid`, NFC o soporte de hardware distinto de immurok.
- Credenciales residentes/discoverable y flujo usernameless.
- Cifrado en reposo de claves privadas en esta fase.
- Publicación en tiendas de extensiones y soporte Windows/macOS.

## Decisions

### D1. Socket real del daemon: `/run/immurok/pam.sock`

Se usa el socket de PAM/CLI, no `agent.sock` (reservado al agente SSH) ni rutas ficticias. Precedencia: `IMMUROK_SOCKET` > `config.socket_path` > `/run/immurok/pam.sock`.

**Alternativa descartada:** implementar contra `/run/immurok/daemon.sock` y un protocolo JSON inventado; habría requerido un adaptador ficticio y no funcionaría en producción.

### D2. Protocolo `FP:VERIFY` de texto

Una conexión por verificación, petición `FP:VERIFY\n`, lectura de una línea acotada a 64 KiB. `OK:MATCH` = autorizado; `OK:NO_MATCH` = huella incorrecta; `DENY:*`/`ERROR:*` = fallo del daemon; timeout = `VERIFY_TIMEOUT`.

**Alternativa descartada:** reutilizar una conexión persistente; el daemon sirve una petición por conexión y el ahorro es irrelevante.

### D3. Timeouts coherentes con el daemon

`verify_timeout_secs` por defecto 40 s y mínimo validado 35 s. La extensión espera 60 s. Un timeout de 20 s (especificación original) abortaría antes que el gate BLE de 30 s.

### D4. Librería + binario fino

`src/lib.rs` contiene toda la lógica; `main.rs` solo resuelve el modo (host o subcomando) e inicializa logging. Los tests de integración usan la librería y, para el framing, lanzan el binario real.

### D5. CBOR: encoder manual para COSE, `ciborium` para el sobre

El `COSE_Key` se codifica con un encoder mínimo y determinista (mapa de 5 entradas, claves `1`, `3`, `-1`, `-2`, `-3`). El `attestationObject` se serializa con `ciborium` como mapa `{fmt, attStmt, authData}`. Así el layout byte a byte queda cubierto por tests y no depende del orden interno de un `Value`.

### D6. Clave privada en PKCS#8 DER

`p256` expone PKCS#8 y SEC1. Se persiste PKCS#8 por ser autodescriptivo y permitir `SigningKey::from_pkcs8_der`. El `credential_id` son 32 bytes de `OsRng`.

### D7. `error` estructurado

La respuesta usa `error: { code, message }`. Los códigos son estables y la extensión decide el fallback por código. Se hace fallback para todos salvo `INVALID_STATE`, que se propaga como `DOMException` para impedir registros duplicados. El `message` es genérico y no filtra rutas ni detalles internos; el detalle completo va a `tracing`.

### D8. Un único manifest MV3

`background` declara `service_worker` y `scripts`. Chrome ≥121 ignora `scripts` en MV3; Firefox ≥121 usa `scripts` como event page. `content_scripts[].world` (`MAIN`/`ISOLATED`) está soportado en Firefox desde 128, el mínimo declarado. No se necesitan dos manifests.

### D9. La extensión reconstruye la credencial, no la falsifica

Se crea un objeto con `Object.create(PublicKeyCredential.prototype)` y se definen `id`, `rawId`, `type`, `response`, `authenticatorAttachment`, `getClientExtensionResults()` y `toJSON()`. El host devuelve `publicKey` (SPKI DER), `publicKeyAlgorithm` y `authenticatorData` también en registro, de modo que `getPublicKey()`, `getPublicKeyAlgorithm()` y `getAuthenticatorData()` sean funcionales; `getTransports()` devuelve `[]`. `instanceof` funciona porque el hook vive en el mismo realm (MAIN) y captura los prototipos al arrancar.

### D10. Seguridad del puente

- Validación de `origin` y `rpId` **antes** de cualquier operación criptográfica o UV.
- `allowed_rp_ids` vacío rechaza todo (fail-closed).
- Validación opcional de `allowed_extension_origins` sobre el argumento que pasa el navegador (Chrome `chrome-extension://<id>/`, Firefox ID).
- stdout reservado al protocolo; logs a stderr.
- SQLite con directorio `0700` y fichero `0600`.
- Sin credenciales ni claves en la página: el mundo MAIN solo recibe la respuesta WebAuthn.
- Mensajes de error públicos; los detalles internos nunca salen del proceso.

### D11. Flujos

**Create:**

1. Validar petición, origen, RP y allowlist; después longitudes, `challenge` y `user.id`.
2. Decodificar `challenge` y `user.id`; rechazar vacíos o mayores de 64 bytes en `user.id`.
3. Si `excludeCredentials` contiene un `credential_id` del `rpId` → `INVALID_STATE` sin UV.
4. UV obligatoria si `require_uv_on_register = true` o si el RP envía `userVerification: "required"`. Sin `MATCH` no se genera ni persiste nada. Si no se exige UV, no se contacta con el daemon y el flag UV queda a cero.
5. Generar clave P-256 y `credential_id`; construir `authData` (`0x45` con UV, `0x41` sin UV), COSE_Key, `attestationObject` y `clientDataJSON`.
6. Persistir en una transacción con `sign_count = 1`.
7. Responder con IDs, `clientDataJSON`, `attestationObject`, `authenticatorData`, `publicKey` SPKI y `publicKeyAlgorithm = -7`.

**Get:**

1. Validar petición, origen y `rpId`.
2. Si `allowCredentials` está vacío, seleccionar la credencial del `rpId` solo si hay exactamente una (login usernameless de un único usuario); con cero o varias → `NOT_ALLOWED`. Si la lista no está vacía, buscar credenciales del `rpId` filtradas por esos IDs; sin coincidencias → `NOT_ALLOWED` (fallback) antes de UV.
3. `FP:VERIFY` obligatorio; sin `MATCH` → error y sin firma.
4. Incrementar `sign_count` de forma atómica y leer el nuevo valor; si alcanza `u32::MAX`, abortar.
5. Construir `authData` de 37 bytes (`0x05`), `clientDataJSON`, firmar `authData || SHA-256(clientDataJSON)` y serializar DER.
6. Responder con `authenticatorData`, `signature`, `userHandle` y `clientDataJSON`.

### D12. Mapeo de errores

| Condición | Código | Fallback |
|---|---|---|
| JSON o esquema inválido | `INVALID_REQUEST` | Sí |
| `action` desconocida | `UNSUPPORTED_ACTION` | Sí |
| Origen/RP no permitido | `ORIGIN_NOT_ALLOWED` | Sí |
| Credencial excluida ya existe | `INVALID_STATE` | **No** (DOMException) |
| Sin credencial para el RP o `allowCredentials` vacío | `NOT_ALLOWED` | Sí |
| Huella no coincide | `USER_VERIFICATION_FAILED` | Sí |
| Socket ausente/permiso/daemon caído | `DAEMON_UNAVAILABLE` | Sí |
| Sin respuesta en plazo | `VERIFY_TIMEOUT` | Sí |
| SQLite corrupto o error de escritura | `STORAGE_ERROR` | Sí |
| Firma/clave inválida | `CRYPTO_ERROR` | Sí |
| Cualquier otro fallo interno | `HOST_INTERNAL` | Sí |

### D13. UV veraz y límites de entrada

El flag UV de `authData` refleja lo que realmente ocurrió: solo se activa tras un `OK:MATCH` fresco. `userVerification: "required"` del RP prevalece sobre `require_uv_on_register = false`. Las entradas se acotan antes de tocar criptografía o disco: frame 1 MiB, `challenge` 1024 B, `user.id` 64 B, textos 256 B, respuesta del daemon 64 KiB.

### D14. Usernameless con una sola credencial

Pocket ID inicia sesión sin usuario (`allowCredentials: []`). Con exactamente una credencial para el `rpId` el host la selecciona, exige UV y devuelve su `userHandle`; con cero o varias responde `NOT_ALLOWED` y el navegador usa su autenticador.


### D15. Reenganche del hook

Bitwarden instala su script FIDO2 en el mundo MAIN después de  y asigna  sobre nuestro hook, que es escribible. Resultado observado: el sensor no parpadea y aparece su UI porque el host nativo nunca se invoca. El hook se reinstala en varios ciclos (microtask, 0/250/2000 ms, , ) capturando como fallback la implementación vigente, de modo que el puente recupera prioridad y el fallback sigue llegando a la otra extensión. No se usan propiedades no escribibles ni polling: si un tercero inyecta después de , gana él.

## Risks / Trade-offs


- **Usernameless limitado:** `allowCredentials` vacío solo funciona con una única credencial del `rpId`; con varias se devuelve `NOT_ALLOWED` y se cae al autenticador del navegador. Las credenciales residentes completas quedan para fase 2.
- **Dependencia de sesión logind:** si el host se lanza fuera de una sesión activa, el daemon puede rechazarlo; se traduce a `DAEMON_UNAVAILABLE` y fallback.
- **Reconstrucción parcial de la API:** algunos RP podrían inspeccionar métodos no implementados; se cubren los usados por Pocket ID y los métodos estándar de lectura.
- **Claves en claro:** mitigado por permisos; el cifrado en reposo queda como deuda declarada.
- **Compatibilidad de manifest:** Chrome ≥121 y Firefox ≥128; versiones anteriores quedan fuera de soporte.
- **Hook global:** la extensión se inyecta en todas las webs https; hay rate limit por documento y el host rechaza orígenes no configurados, pero cada intento ajeno puede lanzar un proceso nativo antes del fallback.
