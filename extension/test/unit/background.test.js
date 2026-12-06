/*
 * Tests del background (service worker): validacion de peticiones y reenvio
 * al host nativo. Escenarios 1-7 del spec bridge (lado extension).
 */
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { runInSandbox } = require("./helpers/env");

const ORIGIN = "https://example.test";
const PIN = "1234";

function setup(options) {
  const settings = options || {};
  const state = { listener: null, native: [] };
  const runtime = {
    lastError: null,
    onMessage: {
      addListener(listener) {
        state.listener = listener;
      }
    }
  };
  if (settings.promiseBased) {
    // Firefox: promesa, el tercer argumento (callback) se ignora a proposito.
    runtime.sendNativeMessage = function sendNativeMessage(host, message) {
      state.native.push({ host, message });
      if (settings.failNative) {
        return Promise.reject(new Error("Specified native messaging host not found."));
      }
      return Promise.resolve(settings.hostResponse ? settings.hostResponse(message) : { ok: true });
    };
  } else {
    runtime.sendNativeMessage = function sendNativeMessage(host, message, callback) {
      state.native.push({ host, message });
      if (settings.failNative) {
        runtime.lastError = { message: "Specified native messaging host not found." };
        callback(undefined);
        runtime.lastError = null;
        return;
      }
      callback(settings.hostResponse ? settings.hostResponse(message) : { ok: true });
    };
  }
  const globals = settings.promiseBased ? { browser: { runtime }, console } : { chrome: { runtime }, console };
  runInSandbox("background.js", globals);
  assert.equal(typeof state.listener, "function", "background debe registrar onMessage");

  function send(message) {
    return new Promise((resolve) => {
      const keepAlive = state.listener(message, {}, resolve);
      if (keepAlive !== true) {
        resolve(undefined);
      }
    });
  }

  return { state, runtime, send };
}

/** Evita que un fallo de callback cuelgue el runner: convierte el cuelgue en fallo. */
function deadline(promise, label) {
  let timer;
  const guard = new Promise((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error("sin respuesta del background: " + label)), 250);
  });
  return Promise.race([promise, guard]).finally(() => clearTimeout(timer));
}

test("background: reenvia 'discoverable' con pin y fuerza el id", async () => {
  const { state, send } = setup({ hostResponse: () => ({ ok: true, credentials: [], totalCount: 0, id: "otro" }) });
  const response = await send({ id: "req-1", action: "discoverable", origin: ORIGIN, rpId: "example.test", pin: PIN });

  assert.equal(state.native.length, 1);
  assert.equal(state.native[0].message.action, "discoverable");
  assert.equal(state.native[0].message.pin, PIN);
  assert.equal(response.id, "req-1", "el background sobrescribe el id de correlacion");
  assert.equal(response.ok, true);
});

test("background: reenvia 'get' usernameless con credentialId + pin", async () => {
  const { state, send } = setup({ hostResponse: (message) => ({ ok: true, credentialId: message.credentialId }) });
  const response = await send({
    id: "req-2",
    action: "get",
    origin: ORIGIN,
    rpId: "example.test",
    challenge: "Y2hhbGxlbmdl",
    credentialId: "Y3JlZA",
    pin: PIN
  });

  assert.equal(state.native[0].message.credentialId, "Y3JlZA");
  assert.equal(state.native[0].message.pin, PIN);
  assert.equal(response.credentialId, "Y3JlZA");
});

test("background: acepta 'cancel' y la reenvia al host", async () => {
  const { state, send } = setup({ hostResponse: () => ({ ok: true }) });
  const response = await send({ id: "req-3", action: "cancel", origin: ORIGIN });

  assert.equal(state.native.length, 1);
  assert.equal(state.native[0].message.action, "cancel");
  assert.equal(response.ok, true);
});

test("background: rechaza acciones desconocidas sin tocar el host", async () => {
  const { state, send } = setup();
  const response = await send({ id: "req-4", action: "deleteEverything", origin: ORIGIN });

  assert.equal(state.native.length, 0);
  assert.equal(response.ok, false);
  assert.equal(response.error.code, "INVALID_REQUEST");
});

test("background: rechaza peticiones sin id u origin", async () => {
  const { state, send } = setup();
  const noId = await send({ action: "discoverable", origin: ORIGIN });
  const noOrigin = await send({ id: "req-5", action: "discoverable" });

  assert.equal(state.native.length, 0);
  assert.equal(noId.error.code, "INVALID_REQUEST");
  assert.equal(noOrigin.error.code, "INVALID_REQUEST");
});

test("background: host no disponible -> HOST_UNAVAILABLE con el id de la peticion", async () => {
  const { send } = setup({ failNative: true });
  const response = await send({ id: "req-6", action: "discoverable", origin: ORIGIN, rpId: "example.test", pin: PIN });

  assert.equal(response.ok, false);
  assert.equal(response.error.code, "HOST_UNAVAILABLE");
  assert.equal(response.id, "req-6");
});

test("background: respuesta vacia del host -> HOST_UNAVAILABLE", async () => {
  const { send } = setup({ hostResponse: () => null });
  const response = await send({ id: "req-7", action: "get", origin: ORIGIN });

  assert.equal(response.error.code, "HOST_UNAVAILABLE");
});

/* -------------------------------------------------------------------- *
 * Auditoria M3: MAYOR 3 (promesas de Firefox) y #11 (validacion)
 * -------------------------------------------------------------------- */

test("mayor 3: con browser.* (promesas) el exito no depende del callback", async () => {
  const { state, send } = setup({
    promiseBased: true,
    hostResponse: () => ({ ok: true, credentials: [], totalCount: 0, id: "otro" })
  });

  const response = await deadline(
    send({ id: "req-p1", action: "discoverable", origin: ORIGIN, rpId: "example.test", pin: PIN }),
    "exito con promesa"
  );

  assert.equal(state.native.length, 1);
  assert.equal(response.ok, true);
  assert.equal(response.id, "req-p1", "se fuerza el id de correlacion");
});

test("mayor 3: con browser.* el rechazo se traduce a HOST_UNAVAILABLE", async () => {
  const { send } = setup({ promiseBased: true, failNative: true });

  const response = await deadline(
    send({ id: "req-p2", action: "discoverable", origin: ORIGIN, rpId: "example.test", pin: PIN }),
    "error con promesa"
  );

  assert.equal(response.ok, false);
  assert.equal(response.error.code, "HOST_UNAVAILABLE");
  assert.equal(response.id, "req-p2");
});

test("menor 11: pin no valido -> INVALID_REQUEST sin tocar el host", async () => {
  const { state, send } = setup();

  const cases = [
    { id: "bad-pin-type", action: "discoverable", origin: ORIGIN, rpId: "example.test", pin: 1234 },
    { id: "bad-pin-short", action: "discoverable", origin: ORIGIN, rpId: "example.test", pin: "12" },
    { id: "bad-pin-alpha", action: "discoverable", origin: ORIGIN, rpId: "example.test", pin: "abcd" },
    { id: "bad-pin-long", action: "discoverable", origin: ORIGIN, rpId: "example.test", pin: "1".repeat(65) }
  ];

  for (const message of cases) {
    const response = await send(message);
    assert.equal(response.ok, false, message.id);
    assert.equal(response.error.code, "INVALID_REQUEST", message.id);
  }
  assert.equal(state.native.length, 0, "nada invalido llega al host nativo");
});

test("menor 11: credentialId no valido -> INVALID_REQUEST sin tocar el host", async () => {
  const { state, send } = setup();

  const cases = [
    { id: "bad-cred-type", action: "get", origin: ORIGIN, rpId: "example.test", challenge: "Y2hhbGxlbmdl", credentialId: 42, pin: PIN },
    { id: "bad-cred-b64", action: "get", origin: ORIGIN, rpId: "example.test", challenge: "Y2hhbGxlbmdl", credentialId: "no vale!", pin: PIN },
    { id: "bad-cred-len", action: "get", origin: ORIGIN, rpId: "example.test", challenge: "Y2hhbGxlbmdl", credentialId: "a".repeat(513), pin: PIN }
  ];

  for (const message of cases) {
    const response = await send(message);
    assert.equal(response.error.code, "INVALID_REQUEST", message.id);
  }
  assert.equal(state.native.length, 0);
});
