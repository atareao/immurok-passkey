# Spec Delta

## Purpose

Expone el cambio de proveedor de desbloqueo desde la CLI, con PIN por stdin cuando haga falta.

## ADDED Requirements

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
