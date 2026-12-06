# Fix: PIN en login usernameless y credenciales resident

## Qué es

Diagnóstico y corrección de dos problemas que impedían usar passkeys de
`immurok-passkey` en sitios reales (Pocket ID, Gitea) con el proveedor de
desbloqueo `keyring` (sin PIN):

1. **El flujo usernameless pedía el PIN siempre**, aunque el proveedor del host
   fuese `keyring`/`tpm2` (que no necesita PIN).
2. **Pocket ID no podía autenticar** porque la única credencial registrada para
   su `rpId` no era *discoverable* (resident), y su login es usernameless: el
   picker salía vacío y no había nada que firmar.

## Ficheros implicados

| Fichero | Papel |
|---|---|
| `extension/content.js` | `runUsernameless`: ahora intenta `discoverable` sin PIN y solo pide PIN ante `INVALID_PIN`. |
| `src/webauthn/flow.rs` | `wants_resident`: define cuándo una alta se guarda como *discoverable* (`residentKey` `required`/`preferred` → sí; `discouraged` o ausente → no). |
| `~/.config/immurok-passkey/config.toml` | `allowed_rp_ids` debe incluir `rps` usados (se añadió `gitea.territoriolinux.es`). |
| `~/.local/share/immurok-passkey/credentials.db` | Flag `discoverable` por credencial (metadato que decide si aparece en el picker usernameless). |

## Cómo funciona el flujo

1. `inject.js` detecta un `get` sin `allowCredentials` (o
   `mediation: "conditional"`) y lo clasifica como usernameless → `action: discoverable`.
2. `content.js` (`runUsernameless`) pide al host la lista de credenciales
   residentes para el `rpId`.
3. Muestra el **picker**; al elegir una, envía `get` con `credentialId` (y el
   `pin` solo si aplica) y el host firma.

### Antes

`runUsernameless` terminaba con `showPin();` **incondicional**, así que pedía PIN
aunque el host fuera `keyring`. El usuario que había desactivado el PIN no podía
continuar.

### Ahora

`runUsernameless` termina con `listDiscoverable(null)` y en el callback de
`INVALID_PIN` distingue si ya se envió PIN:

- `session.pin === null` → el store usa proveedor `pin`: se muestra el PinPrompt
  sin contar un intento.
- con PIN ya enviado → `retryPin(...)`, cuenta el intento.

Con `keyring`/`tpm2` el host responde `ok` sin PIN (o `UNLOCK_UNAVAILABLE` si el
material no está disponible, que se muestra como aviso y no pide PIN).

## Decisiones

- **Solo pedir PIN ante `INVALID_PIN`.** Se replica el patrón ya correcto de
  `runClassic`. No se pregunta PIN de forma preventiva.
- **`discoverable` es metadato, no material criptográfico.** La clave privada se
  guarda igual para credenciales residentes y no residentes; el flag solo decide
  si `list_discoverable` la ofrece. Por eso marcar una credencial existente como
  `discoverable=1` es una **reparación puntual** válida, no altera la firma.
- **No cambiar el valor por defecto de residencia.** `wants_resident` sigue el
  estándar (`residentKey` ausente = `discouraged`). Si un RP quiere login
  usernameless debe pedir `residentKey: "required" | "preferred"` al registrar.

## Configuración

- `allowed_rp_ids` (config.toml): debe contener cada `rpId` que se use. Ejemplo
  actual: `["pocketid.territoriolinux.es", "gitea.territoriolinux.es", "localhost"]`.
- Proveedor de desbloqueo: `immurok-passkey unlock provider` → `keyring (schema v3)`.

## Cómo habilitar / verificar

1. Tras tocar `extension/content.js`:
   ```bash
   just ext-package
   unzip -o -q dist/immurok-passkey-0.2.0.zip -d ~/.local/share/immurok-passkey/e2e-ext
   # Recargar la extensión en brave://extensions y refrescar las pestañas
   ```
2. Sonda directa al host (sin navegador) de la lista discoverable:
   petición `{"action":"discoverable","origin":"https://pocketid…","rpId":"pocketid…","pin":null}`
   → debe devolver `credentials:[...]`.
3. Flujo real: en Pocket ID, botón passkey → picker con el usuario → huella →
   `get` firmado (`signCount` incrementa).

## Follow-ups

- **Gitea**: no tiene ninguna credencial registrada con immurok. Hay que
  registrarla desde *Settings → Security → Add passkey* (debe quedar resident
  para login sin usuario).
- Si una **nueva alta en Pocket ID** volviera a guardarse con `discoverable=0`,
  sería un bug a investigar: revisar la `authenticatorSelection` que envía el
  sitio (`residentKey`/`requireResidentKey`) capturando la petición `create`.
- El spam de log de `immurok-session-agent` (uid 1001) es un tema aparte,
  reportado upstream: `immurok/app-linux-rs` issue #25. Mientras tanto, `mask`
  del unit para `runner`.
