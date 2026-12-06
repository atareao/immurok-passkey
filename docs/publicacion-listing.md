# Publicación en tiendas — textos y assets

Fichas de listing para **Chrome Web Store (CWS)** y **Firefox AMO**. La mecánica
de empaquetado está en [`fase2-publicacion-stores.md`](./fase2-publicacion-stores.md).

## Datos comunes

| Campo | Valor |
|---|---|
| Nombre | `immurok Passkey Bridge` |
| Versión | `0.2.0` (coordinar con `Cargo.toml` y `manifest.json`) |
| Id. Firefox | `immurok-passkey@atareao.es` (fijo en `browser_specific_settings.gecko.id`) |
| Id. Chrome | se asigna al publicar; ver nota de ID en `fase2-publicacion-stores.md` |
| Categoría | Productividad (Chrome) / Seguridad y privacidad (AMO) |
| Idiomas | Español (principal) + Inglés |

## Chrome Web Store

**Short description (≤132 caracteres)**
> Usa tus passkeys de immurok en el navegador. La clave privada y el PIN nunca salen de tu equipo.

**Descripción detallada**
> immurok Passkey Bridge conecta el navegador con el autenticador biométrico
> immurok instalado en tu equipo, para crear y usar passkeys (WebAuthn) en
> cualquier sitio.
>
> Cómo funciona:
> - La extensión intercepta `navigator.credentials` en el sitio y delega en un
>   host local (`immurok`, instalado por el usuario en su equipo).
> - La verificación se hace con la huella en el dispositivo immurok.
> - La clave privada, las credenciales y el PIN se quedan en el equipo; nunca se
>   envían a ningún servidor.
>
> Requisitos:
> - Tener instalado el paquete `immurok` (aporta el host nativo).
> - Registrar el host de mensajería: `immurok-passkey install --extension-id <ID>`.
>
> Privacidad: no se recogen datos personales, no hay telemetría, analítica ni
> conexiones de red. Ver la política de privacidad.

**Justificación del permiso `nativeMessaging`**
> Es el único canal con el host local de immurok (`es.atareao.immurok.passkey`).
> Sin él no se pueden crear ni usar passkeys. La extensión no usa `tabs`,
> `scripting`, `storage`, `cookies` ni `webRequest`.

**Declaración de uso de datos (Privacy practices)**
- No se recogen datos del usuario.
- No se venden ni transfieren datos a terceros.
- No se usa para fines no relacionados con la funcionalidad.
- No se usa para determinar solvencia ni para préstamos.

**Reviewer notes**
> Esta extensión requiere un host de mensajería nativo local instalado por el
> usuario mediante el paquete `immurok` y registrado con
> `immurok-passkey install --extension-id <ID>`. Sin el host, la extensión cede
> el control al autenticador del navegador (no rompe nada). La clave privada y el
> PIN nunca salen del equipo; no hay código remoto ni `eval`. Probado con Pocket
> ID y el harness incluido en la documentación.

## Firefox AMO

**Summary (≤250 caracteres)**
> Puente WebAuthn/Passkey hacia el autenticador biométrico immurok local. La
> clave privada y el PIN se quedan en tu equipo; no hay telemetría ni conexiones
> de red.

**Descripción / About**
> Igual que en Chrome: intercepta `navigator.credentials` y delega en el host
> local de immurok para crear/autenticar passkeys con huella. Requiere el paquete
> `immurok` y `immurok-passkey install --extension-id immurok-passkey@atareao.es`.
> Usa `content_scripts` con `world: "MAIN"` (Firefox ≥128) limitado a envolver
> `navigator.credentials`.

**Notas al revisor (AMO)**
> `nativeMessaging` hacia un host local instalado por el usuario. `world: "MAIN"`
> es necesario para envolver `navigator.credentials`; el código solo intercepta
> `create`/`get` de WebAuthn y delega el resto al original. Sin host, todo cede
> al autenticador del navegador.

**Declaración de datos AMO**: no recoge ni transmite datos.

## Assets a producir (no automatizable)

| Asset | Tamaño | Uso | Estado |
|---|---|---|---|
| Icono | 128×128 | CWS + AMO | ✅ ya en el zip |
| Icono | 16/32/48 | barra/herramientas | ✅ ya en el zip |
| Promo small | 440×280 | CWS | ⬜ pendiente |
| Promo marquee | 1400×560 | CWS | ⬜ pendiente |
| Capturas | 1280×800 (3–5) | CWS + AMO | ⬜ pendiente |

Sugerencia de capturas: (1) picker de credenciales, (2) petición de huella/PIN,
(3) registro de passkey en un sitio, (4) ajustes de privacidad del listing.
