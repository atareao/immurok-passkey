# Spec Delta

## Purpose

Hace explícita la matriz de compilación del host y el comportamiento del subcomando `unlock`
cuando el soporte TPM no está compilado.

## ADDED Requirements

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
