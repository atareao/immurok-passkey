# Spec Delta

## Purpose

Desacopla la clave maestra de su origen (PIN, keyring o TPM) sin tocar el formato de los blobs.

## ADDED Requirements

### Requirement: Origen de la clave maestra por proveedor

La clave maestra MUST ser siempre de 32 bytes y MUST proceder de un único proveedor declarado en
el almacén: `pin` (Argon2id del PIN con el salt persistido), `keyring` (secreto de 32 bytes
custodiado por el Secret Service) o `tpm2` (secreto de 32 bytes sellado al TPM). El cifrado de
los blobs MUST ser idéntico en los tres casos y MUST NOT incluir el salt ni material del
proveedor dentro del blob.

#### Scenario: mismo formato de blob

- **WHEN** se cifra una credencial con proveedor `pin` y otra con `keyring`
- **THEN** ambos `EncryptedBlob` tienen la misma estructura y se descifran con su clave maestra
  respectiva, sin metadatos adicionales en el blob

#### Scenario: clave de proveedor generada aleatoriamente

- **WHEN** se activa `keyring` o `tpm2`
- **THEN** la clave maestra tiene 32 bytes generados con un CSPRNG y nunca se deriva del PIN

### Requirement: Custodia de la clave del proveedor

Con proveedor `keyring`, la clave MUST guardarse en el Secret Service bajo un nombre de servicio
propio y una cuenta derivada del almacén, y MUST NOT escribirse nunca en disco ni en la base de
datos. Con proveedor `tpm2`, la clave MUST sellarse al TPM del equipo y el blob sellado MUST
guardarse con permisos `0600`; el secreto en claro MUST NOT persistirse. En ambos casos el
material MUST zeroizarse en memoria tras su uso.

#### Scenario: keyring no escribe en disco

- **WHEN** se activa el proveedor `keyring`
- **THEN** no aparece ningún fichero nuevo con la clave maestra y la base de datos solo guarda el
  nombre del proveedor

#### Scenario: TPM de otro equipo

- **WHEN** el blob sellado se copia a una máquina con otro TPM
- **THEN** el desbloqueo falla con `UNLOCK_UNAVAILABLE` y no se descifra ninguna credencial

### Requirement: Código de error de desbloqueo no disponible

Cuando el material del proveedor no se puede obtener (Secret Service inaccesible o sin entrada,
TPM ausente o blob no sellable), el host MUST responder con el código `UNLOCK_UNAVAILABLE` y
MUST NOT caer a otro proveedor, a un PIN ni a texto claro.

#### Scenario: entrada del keyring borrada

- **WHEN** se elimina la entrada del Secret Service y se intenta un `get`
- **THEN** la respuesta es `{ok:false, error:{code:"UNLOCK_UNAVAILABLE"}}` y la credencial no se
  descifra
