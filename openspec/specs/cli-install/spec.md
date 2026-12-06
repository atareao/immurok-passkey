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

### Requirement: Estado del cifrado (`pin status`)

`immurok-passkey pin status` MUST informar de la versión de esquema del almacén y de si está
cifrado. MUST NOT pedir PIN ni modificar la base de datos. MUST terminar con código 0 cuando el
almacén se puede abrir, y con código distinto de 0 (con el error en stderr) cuando no.

#### Scenario: almacén claro

- **WHEN** se ejecuta `pin status` sobre una base v1
- **THEN** imprime que el almacén no está cifrado e indica `schema v1`

#### Scenario: almacén cifrado

- **WHEN** se ejecuta `pin status` sobre una base v2
- **THEN** imprime que el almacén está cifrado e indica `schema v2`

### Requirement: Migración al cifrado (`pin migrate`)

`immurok-passkey pin migrate` MUST derivar la clave maestra con Argon2id (parámetros por
defecto), validar el canario y re-cifrar en una única transacción todos los
`private_key_der`, dejándolos `NULL`. MUST ser idempotente: sobre una base ya cifrada MUST
validar el PIN y no re-cifrar nada. Un PIN inválido o un fallo a mitad MUST dejar la base
byte-idéntica y terminar con código distinto de 0.

#### Scenario: migración desde v1

- **WHEN** se ejecuta `pin migrate` sobre una base v1 con credenciales
- **THEN** `schema_version` pasa a 2, cada credencial tiene `encrypted_blob` no nulo y
  `private_key_der` es `NULL`
- **AND** `storage_config` contiene `kdf_salt` y `canary`
- **AND** `immurok-passkey list` sigue listando las mismas credenciales

#### Scenario: migración idempotente

- **WHEN** se repite `pin migrate` con el mismo PIN sobre la base ya cifrada
- **THEN** no se re-cifra ninguna fila y el comando termina con código 0

#### Scenario: PIN incorrecto sobre base cifrada

- **WHEN** se ejecuta `pin migrate` sobre una base v2 con un PIN distinto
- **THEN** el comando falla con error de PIN inválido y la base no cambia

### Requirement: Rotación de PIN (`pin rotate`)

`immurok-passkey pin rotate` MUST leer el PIN actual y el nuevo, validar el actual contra el
canario y re-cifrar canario y blobs en una sola transacción con una clave derivada del PIN
nuevo. Tras el comando, el PIN anterior MUST dejar de valer y el nuevo MUST permitir descifrar
todas las credenciales. Un fallo MUST revertir la transacción completa.

#### Scenario: rotación correcta

- **WHEN** se rota el PIN con el PIN actual correcto
- **THEN** una firma posterior con el PIN nuevo tiene éxito y con el anterior falla

#### Scenario: PIN actual incorrecto

- **WHEN** se rota el PIN con un PIN actual equivocado
- **THEN** el comando termina con error y la base sigue funcionando con el PIN anterior

### Requirement: Entrada de PIN por stdin

Los comandos que necesitan PIN MUST leerlo de la entrada estándar y MUST NOT aceptar el PIN
como argumento de línea de comandos. MUST rechazar un PIN de menos de 4 caracteres o de más
de 128 sin tocar la base de datos, y MUST NOT escribir el PIN en stdout, stderr ni en logs.

#### Scenario: PIN por argv rechazado

- **WHEN** se invoca el comando con `--pin` como argumento
- **THEN** la CLI falla indicando que el PIN se lee por stdin

#### Scenario: PIN demasiado corto

- **WHEN** el PIN leído por stdin tiene 3 caracteres
- **THEN** el comando falla con un mensaje claro y la base queda intacta

### Requirement: Mensajes y códigos de salida

Las tres acciones MUST escribir los resultados legibles en stdout, los errores en stderr, y
MUST devolver código 0 solo en caso de éxito. Los mensajes MUST NOT incluir material secreto
(PIN, clave maestra, `private_key_der`).

#### Scenario: error de almacén

- **WHEN** el fichero de base de datos no se puede abrir
- **THEN** el mensaje va a stderr, el código es distinto de 0 y no se filtra ninguna ruta
  secreta ni el PIN

### Requirement: Comando `unlock`

`immurok-passkey unlock provider` MUST informar del proveedor activo (`pin`, `keyring` o `tpm2`)
y del estado del almacén sin pedir secretos ni modificarlo. `unlock set-pin`, `unlock
set-keyring` y `unlock set-tpm2` MUST cambiar el proveedor re-cifrando el almacén y MUST informar
del número de credenciales re-cifradas. Todos MUST terminar con código 0 solo si el cambio se
completó.

#### Scenario: consultar el proveedor

- **WHEN** se ejecuta `unlock provider`
- **THEN** imprime el proveedor activo y la versión de esquema y sale con 0

#### Scenario: activar keyring

- **WHEN** se ejecuta `unlock set-keyring` sobre un almacén desbloqueable
- **THEN** informa de las credenciales re-cifradas y el proveedor pasa a `keyring`

#### Scenario: proveedor no disponible

- **WHEN** se ejecuta `unlock set-tpm2` sin acceso al TPM
- **THEN** falla con un mensaje accionable, código distinto de 0 y el almacén sin cambios

### Requirement: Entrada de PIN al cambiar de proveedor

`unlock set-pin` MUST leer el PIN nuevo por stdin (sin eco en TTY, como el resto de comandos) y
MUST rechazar longitudes fuera de 4..=128 sin tocar el almacén. Cuando el proveedor actual sea
`pin`, MUST leer además el PIN actual para desbloquear antes del re-cifrado, en ese orden.

#### Scenario: PIN nuevo inválido

- **WHEN** el PIN nuevo tiene 3 caracteres
- **THEN** el comando falla con código de uso y el proveedor y los blobs quedan intactos

### Requirement: `unlock` en un build sin `tpm2`

Compilado sin la feature `tpm2`, `immurok-passkey unlock set-tpm2` MUST fallar con el mensaje
`built without tpm2 support`, MUST salir con código distinto de 0 y MUST dejar el almacén sin
cambios. `unlock provider` MUST seguir funcionando y MUST reportar el proveedor, la versión de
esquema y el `key_epoch` sin pedir secretos.

Compilado con la feature (caso por defecto), el comportamiento de `unlock` MUST ser el de la
Fase 4 sin cambios.

#### Scenario: set-tpm2 sin soporte compilado

- **WHEN** se ejecuta `unlock set-tpm2` en un binario `--no-default-features`
- **THEN** imprime `built without tpm2 support`, sale con código distinto de 0 y el proveedor
  activo no cambia

#### Scenario: consultar estado con epoch

- **WHEN** se ejecuta `unlock provider`
- **THEN** imprime proveedor, versión de esquema y `key_epoch`, y sale con 0

### Requirement: Matriz de compilación documentada

La documentación de build MUST indicar qué dependencias del sistema exige cada configuración:
con `tpm2` (por defecto) `libtss2-dev`, `libdbus-1-dev` y `pkg-config`; sin `tpm2`, solo
`libdbus-1-dev` y `pkg-config`. La CI MUST compilar y testear ambas configuraciones.

#### Scenario: build sin TPM en una máquina sin libtss2

- **WHEN** se compila con `cargo build --no-default-features` en una máquina sin `libtss2`
- **THEN** la compilación termina correctamente y el host arranca con proveedor `pin` o `keyring`
