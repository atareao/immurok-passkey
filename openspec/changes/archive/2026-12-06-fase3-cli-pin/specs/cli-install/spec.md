# Spec Delta

## Purpose

Expone desde la CLI el ciclo de vida del PIN para que el cifrado en reposo de la Fase 2 sea
realmente activable por el usuario, sin abrir un nuevo canal hacia el host nativo.

## ADDED Requirements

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
