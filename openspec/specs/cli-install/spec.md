# cli-install Specification

## Purpose
Define la instalación de los manifiestos Native Messaging y las operaciones de inspección y revocación de credenciales desde la línea de comandos.

## Requirements

### Requirement: Instalación de manifiestos nativos

`immurok-passkey install --extension-id <ID>` SHALL escribir el manifiesto `es.atareao.immurok.passkey.json` en los directorios de usuario de Chromium, Google Chrome, Brave, Vivaldi y Firefox. El campo `path` MUST ser la ruta absoluta del ejecutable actual. La operación MUST ser idempotente y MUST usar modo `0644`.

#### Scenario: Instalación en Chromium

- **WHEN** existe `~/.config/chromium` y se ejecuta `install --extension-id abcdefghijklmnop`
- **THEN** se crea `~/.config/chromium/NativeMessagingHosts/es.atareao.immurok.passkey.json` con `allowed_origins = ["chrome-extension://abcdefghijklmnop/"]`

#### Scenario: Instalación en Firefox

- **WHEN** se ejecuta `install`
- **THEN** se crea `~/.mozilla/native-messaging-hosts/es.atareao.immurok.passkey.json` con `allowed_extensions = ["immurok-passkey@atareao.es"]`

#### Scenario: Ejecución repetida

- **WHEN** se ejecuta `install` dos veces con el mismo ID
- **THEN** el contenido final es idéntico y no se duplican entradas

### Requirement: Validación del identificador de extensión

`install` MUST rechazar un `--extension-id` vacío o con caracteres fuera de `[a-p]` (IDs de Chrome) y MUST devolver un error claro sin escribir manifiestos.

#### Scenario: ID inválido

- **WHEN** se pasa `--extension-id "no-es-un-id"`
- **THEN** el comando falla con código distinto de 0 y no escribe ningún fichero

#### Scenario: Directorio de navegador ausente

- **WHEN** un navegador no está instalado
- **THEN** el comando omite ese navegador, informa y continúa con los demás

### Requirement: Listado de credenciales

`immurok-passkey list` SHALL mostrar una tabla con `rp_id`, `user_name`, `sign_count`, `last_used_at` y un prefijo hex del `credential_id`. MUST funcionar sin daemon y sin red.

#### Scenario: Base con credenciales

- **WHEN** existen dos credenciales
- **THEN** la salida contiene dos filas con sus RP y contadores

#### Scenario: Base vacía

- **WHEN** no hay credenciales
- **THEN** el comando informa de que no hay registros y sale con código 0

### Requirement: Revocación por prefijo

`immurok-passkey revoke <prefijo>` MUST comparar el prefijo hex de forma case-insensitive. Si identifica exactamente una credencial, MUST borrarla; si identifica varias, MUST fallar sin borrar y pedir más caracteres; si no identifica ninguna, MUST informar y salir con error.

#### Scenario: Coincidencia única

- **WHEN** el prefijo identifica una sola credencial
- **THEN** se elimina la fila y se confirma la revocación

#### Scenario: Coincidencia múltiple

- **WHEN** el prefijo identifica dos credenciales
- **THEN** no se elimina ninguna y el comando devuelve error

#### Scenario: Sin coincidencias

- **WHEN** el prefijo no existe
- **THEN** el comando devuelve error sin modificar la base
