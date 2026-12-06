# Política de privacidad — immurok Passkey Bridge

Última actualización: 2026-12-06

Esta política cubre la extensión **immurok Passkey Bridge** para Chrome, Edge,
Brave y Firefox, y su host nativo local.

## Qué hace la extensión

La extensión actúa como puente entre el navegador y el autenticador biométrico
**immurok** instalado en tu propio equipo. Cuando un sitio web solicita crear o
usar una passkey (WebAuthn), la extensión reenvía la petición al host local de
immurok, que realiza la verificación con tu huella.

## Qué datos se manejan y dónde

- **Credenciales (claves privadas de passkeys)**: se almacenan **solo en tu
  equipo**, en la base de datos local del host immurok. Nunca se transmiten por
  la red.
- **PIN**: si configuras el proveedor de desbloqueo por PIN, se procesa en local
  dentro de la extensión (Shadow DOM) y se envía solo al host local. Nunca se
  envía a ningún sitio web ni servidor.
- **Identificadores de credencial y datos WebAuthn** (challenge, `rpId`,
  `credentialId`): se usan únicamente para completar la operación solicitada por
  el sitio y se reenvían al host local.

## Lo que la extensión NO hace

- No recoge datos personales.
- No incluye telemetría, analítica ni publicidad.
- No realiza conexiones de red propias.
- No vende ni comparte datos con terceros.
- No usa código remoto ni `eval`.

## Permisos

- `nativeMessaging`: único canal con el host local de immurok. Sin este permiso
  no es posible usar passkeys.
- `content_scripts` limitados a `https://*/*`, `http://localhost/*` y
  `http://127.0.0.1/*` para interceptar `navigator.credentials` en el sitio.

## Servicios de terceros

Ninguno. La extensión no contacta con servidores externos; solo habla con el host
local `es.atareao.immurok.passkey` que tú instalas.

## Cambios en esta política

Cualquier cambio se publicará en esta misma URL y se reflejará en la ficha de la
tienda.

## Contacto

Para cualquier duda sobre privacidad: abre una incidencia en
https://github.com/atareao/immurok-passkey o escribe a través de las vías
indicadas en la ficha de la tienda.
