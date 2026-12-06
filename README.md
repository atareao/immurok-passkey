# immurok-passkey

Puente WebAuthn/Passkey para Linux que permite usar el autenticador biométrico
BLE **immurok** como passkey en el navegador, sin emulación HID.

- Host de Native Messaging en Rust (`src/`), librería + binario fino.
- Extensión MV3 para Chromium ≥121 y Firefox ≥128 (`extension/`).
- Credenciales P-256/ES256 persistidas en SQLite, una clave privada por credencial.
- Verificación biométrica fresca (`FP:VERIFY`) en cada registro y en cada firma.

Issue de seguimiento: [#1](https://github.com/atareao/immurok-passkey/issues/1).
Plan y decisiones: [PLAN.md](PLAN.md). Documentación de la feature:
[docs/webauthn-bridge.md](docs/webauthn-bridge.md).

## Cómo funciona

```mermaid
flowchart LR
  page[Pagina web<br/>mundo MAIN: inject.js]
  content[content.js<br/>mundo ISOLATED]
  bg[background.js]
  host[Host nativo<br/>es.atareao.immurok.passkey]
  daemon[daemon immurok<br/>/run/immurok/pam.sock]
  db[(SQLite<br/>credentials.db)]

  page -->|window.postMessage| content
  content -->|chrome.runtime.sendMessage| bg
  bg -->|sendNativeMessage<br/>u32 + JSON| host
  host -->|UnixStream<br/>FP:VERIFY| daemon
  host --> db
```

La página nunca ve la clave privada: el mundo MAIN solo recibe la respuesta
WebAuthn ya construida. `content.js` reescribe `origin` con `location.origin`
antes de reenviar y el host ata `origin` ↔ `rpId` contra su allowlist.

## Requisitos

- Linux con el daemon `immurok` activo y una sesión logind válida (el socket
  `pam.sock` rechaza clientes sin sesión o sin ser el owner registrado).
- Chrome, Chromium, Brave o Vivaldi ≥121; Firefox ≥128.
- Rust 1.85 o superior (edition 2024) para compilar. La versión está fijada en
  `rust-toolchain.toml` (1.100.0) y `rustup` la instala sola al ejecutar `cargo`
  dentro del repo.
- Dependencias nativas de compilación (matriz completa en
  [`docs/unlock-providers.md`](docs/unlock-providers.md#matriz-de-compilación)):
  - Build por defecto (feature `tpm2` activa): TSS 2.0 (`tss-esapi` enlaza
    `libtss2`) **y** D-Bus (`keyring` con `sync-secret-service` enlaza
    `libdbus-1` vía `dbus-secret-service` → `dbus` → `libdbus-sys`, que
    resuelve `dbus-1` con `pkg-config`).
  - `cargo build --no-default-features`: solo D-Bus, sin `libtss2`. El
    proveedor `tpm2` se sigue parseando y reportando, pero no existe su
    implementación (`unlock set-tpm2` falla con `built without tpm2 support`).
  - Arch: `sudo pacman -S tpm2-tss dbus pkgconf` (sin `tpm2-tss` si compilas
    con `--no-default-features`).
  - Debian/Ubuntu: `sudo apt install libtss2-dev libdbus-1-dev pkg-config`
    (`libtss2-dev` no hace falta con `--no-default-features`).
  - Los enlaces son dinámicos: `libtss2` (solo en builds con `tpm2`) y
    `libdbus-1` tienen que estar también en el host donde corre el binario.
    Sin `libdbus-1` el proveedor `keyring` falla en tiempo de ejecución.
- `sqlite3` no es necesario: `rusqlite` va con la librería embebida.

## Instalación

```bash
cargo build --release

# Chromium/Chrome/Brave/Vivaldi (ID de la extensión desempaquetada, 32 letras a-p)
./target/release/immurok-passkey install --extension-id abcdefghijklmnopabcdefghijklmnop

# Solo Firefox (ID por defecto immurok-passkey@atareao.es)
./target/release/immurok-passkey install
```

`install` es idempotente y escribe manifiestos `0644` en:

| Navegador | Ruta |
|---|---|
| Chromium | `~/.config/chromium/NativeMessagingHosts/` |
| Chrome | `~/.config/google-chrome/NativeMessagingHosts/` |
| Brave | `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/` |
| Vivaldi | `~/.config/vivaldi/NativeMessagingHosts/` |
| Firefox | `~/.mozilla/native-messaging-hosts/` |

El manifiesto apunta a la ruta absoluta del ejecutable actual. Si el directorio
raíz de un navegador no existe se omite; `--force` lo crea igualmente.
`--firefox-extension-id <ID>` cambia el ID de Firefox.

Después, carga la extensión sin empaquetar:

- Chromium: `chrome://extensions` → modo desarrollador → *Cargar descomprimida*
  → selecciona `extension/`. El ID que muestre debe ser el que pasaste a
  `install`.
- Firefox: `about:debugging#/runtime/this-firefox` → *Cargar complemento temporal*
  → `extension/manifest.json`.

## Configuración

Fichero: `~/.config/immurok-passkey/config.toml` (respeta `XDG_CONFIG_HOME`).
La variable `IMMUROK_PASSKEY_CONFIG` fuerza otra ruta.

```toml
socket_path = "/run/immurok/pam.sock"
verify_timeout_secs = 40
allowed_rp_ids = ["auth.example.es", "localhost"]
require_uv_on_register = true
allowed_extension_origins = ["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"]
```

| Clave | Default | Notas |
|---|---|---|
| `socket_path` | `/run/immurok/pam.sock` | `IMMUROK_SOCKET` tiene prioridad sobre este valor. |
| `verify_timeout_secs` | `40` | Mínimo 35: por debajo el host rechaza la configuración. |
| `allowed_rp_ids` | `[]` | Lista vacía = **fail-closed**, rechaza cualquier RP. |
| `require_uv_on_register` | `true` | En `get` la UV es siempre obligatoria. |
| `allowed_extension_origins` | `[]` | Si no está vacía, solo se aceptan esos IDs de extensión. |

Precedencia de rutas: `IMMUROK_PASSKEY_CONFIG` > `$XDG_CONFIG_HOME/immurok-passkey/config.toml`
> `~/.config/immurok-passkey/config.toml`.

Base de datos: `IMMUROK_PASSKEY_DATA_DIR/credentials.db` >
`$XDG_DATA_HOME/immurok-passkey/credentials.db` > `~/.local/share/immurok-passkey/credentials.db`.
El directorio se crea `0700` y el fichero `0600`.

## Uso

```bash
immurok-passkey install [--extension-id ID] [--firefox-extension-id ID] [--force]
immurok-passkey list
immurok-passkey revoke <prefijo-hex>
```

- `list` muestra `rp_id`, `user_name`, `sign_count`, `last_used_at` y el prefijo
  hexadecimal de 8 bytes del `credential_id`. Los caracteres de control se
  escapan antes de imprimir.
- `revoke` compara el prefijo en hexadecimal, sin distinguir mayúsculas. Si
  coincide con más de una credencial no borra nada e informa del número de
  coincidencias.
- Los subcomandos no necesitan el daemon ni el navegador.

## Prueba local

```bash
python3 -m http.server 8000 --directory extension/test
```

Abre `http://localhost:8000/harness.html` y añade `"localhost"` a
`allowed_rp_ids` (con la lista vacía el host rechaza el origen). La página
permite registrar y autenticar, e indica si la operación pasó por el puente o
por el autenticador nativo del navegador (fallback).

## Desarrollo

```bash
just fmt        # cargo fmt --all
just fmt-check
just lint       # clippy --all-targets -- -D warnings
just test       # cargo test --all
just check      # fmt-check + lint + test
just ext-check  # node --check de los JS + jq del manifest
just build
```

CI en `.github/workflows/ci.yml`: job Rust (`fmt`, `clippy`, `test`) y job de
extensión (`node --check` + `jq`).

## Limitaciones (v0.1)

- Usernameless solo con una credencial por RP: `allowCredentials` vacío se resuelve
  si el `rpId` tiene exactamente una; con varias, `NOT_ALLOWED` y autenticador del
  navegador.
- Claves privadas sin cifrar en reposo; la protección es el permiso `0600`.
- Solo frame superior: WebAuthn dentro de iframes no pasa por el puente.
- La extensión se inyecta en todas las webs `https`, aunque el host rechaza
  orígenes no configurados (rate limit de 12 peticiones/minuto por documento).
- Sin iconos, sin publicación en tiendas, sin Windows ni macOS.
- `getTransports()` devuelve `[]` por no existir un transporte WebAuthn estándar
  para BLE.

## Seguridad

- `allowed_rp_ids` vacío rechaza todo; comparación exacta de `rpId`.
- `origin` debe ser `https://<rpId>` (o `http://localhost`, `127.0.0.1`,
  `[::1]` en desarrollo), sin userinfo ni puerto no estándar.
- UV fresca en cada firma; el flag UV de `authData` solo se activa tras un
  `OK:MATCH` real.
- Contador de firmas atómico y comprobado antes de firmar.
- Mensajes de error públicos: rutas y detalles internos solo van a stderr.
- stdout reservado al protocolo Native Messaging; logs por stderr.

## Licencia

MIT OR Apache-2.0, según `Cargo.toml`. Textos en `LICENSE-MIT` y `LICENSE-APACHE`.
