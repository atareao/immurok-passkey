/*
 * Tests del hook en el mundo MAIN: deteccion de allowCredentials vacio /
 * mediation conditional, peticion discoverable y fallback intacto.
 * Escenarios 1, 7 y 9 del spec extension.
 */
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { runInSandbox } = require("./helpers/env");

const ORIGIN = "https://example.test";
const RP_ID = "example.test";

function b64(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

const CHALLENGE = new Uint8Array(32).fill(7);
const CHALLENGE_B64 = b64(CHALLENGE);
const CRED_ID = b64([0xaa, 0xbb, 0xcc]);
const USER_HANDLE = b64([0x01, 0x02]);

function assertionResponse(overrides) {
  return Object.assign(
    {
      ok: true,
      credentialId: CRED_ID,
      clientDataJSON: b64([0x7b, 0x7d]),
      authenticatorData: b64([0x00, 0x01]),
      signature: b64([0xde, 0xad]),
      userHandle: USER_HANDLE,
      signCount: 3
    },
    overrides
  );
}

function buildSandbox() {
  const posts = [];
  const listeners = new Map();
  const nativeCalls = [];
  const credentials = {
    create(options) {
      nativeCalls.push({ action: "create", options });
      return Promise.resolve("native-create");
    },
    get(options) {
      nativeCalls.push({ action: "get", options });
      return Promise.resolve("native-get");
    }
  };
  const window = {
    addEventListener(type, listener) {
      const key = String(type);
      const list = listeners.get(key) || [];
      list.push(listener);
      listeners.set(key, list);
    },
    removeEventListener() {},
    postMessage(message, targetOrigin) {
      posts.push({ message, targetOrigin });
    }
  };
  let counter = 0;
  runInSandbox("inject.js", {
    window,
    navigator: { credentials },
    location: { origin: ORIGIN, hostname: RP_ID },
    crypto: {
      randomUUID() {
        counter += 1;
        return "req-" + counter;
      }
    },
    btoa,
    atob,
    setTimeout() {
      return 0;
    },
    clearTimeout() {},
    queueMicrotask(listener) {
      listener();
    },
    console
  });

  function emit(payload) {
    for (const listener of listeners.get("message") || []) {
      listener({ source: window, origin: ORIGIN, data: { source: "immurok-ext", payload } });
    }
  }

  function lastRequest() {
    const request = posts[posts.length - 1];
    assert.ok(request, "inject.js debe enviar una peticion al content script");
    return request.message.payload;
  }

  return { posts, emit, nativeCalls, credentials, window, lastRequest };
}

function tick() {
  return new Promise((resolve) => setImmediate(resolve));
}

test("escenario 1: allowCredentials vacio + conditional -> discoverable y resolucion con la asercion", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.get({
    publicKey: { challenge: CHALLENGE, rpId: RP_ID, allowCredentials: [] },
    mediation: "conditional"
  });
  await tick();

  const request = sandbox.lastRequest();
  assert.equal(request.action, "discoverable");
  assert.equal(request.rpId, RP_ID);
  assert.equal(request.challenge, CHALLENGE_B64);
  assert.equal(request.origin, ORIGIN);
  assert.equal("pin" in request, false, "el hook de MAIN nunca maneja el PIN");

  sandbox.emit(assertionResponse({ id: request.id }));
  const credential = await promise;

  assert.equal(credential.type, "public-key");
  assert.equal(credential.id, CRED_ID);
  assert.equal(credential.response.signature.byteLength, 2);
  assert.equal(sandbox.nativeCalls.length, 0, "no se delega cuando el host responde");
});

test("escenario 1: allowCredentials ausente tambien dispara discoverable", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.get({ publicKey: { challenge: CHALLENGE, rpId: RP_ID } });
  await tick();

  assert.equal(sandbox.lastRequest().action, "discoverable");
  sandbox.emit(assertionResponse({ id: sandbox.lastRequest().id }));
  await promise;
});

test("escenario 9: host no disponible -> fallback al autenticador nativo", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.get({
    publicKey: { challenge: CHALLENGE, rpId: RP_ID, allowCredentials: [] },
    mediation: "conditional"
  });
  await tick();

  sandbox.emit({ id: sandbox.lastRequest().id, ok: false, error: { code: "HOST_UNAVAILABLE", message: "sin host" } });
  const result = await promise;

  assert.equal(result, "native-get");
  assert.equal(sandbox.nativeCalls.length, 1);
  assert.equal(sandbox.nativeCalls[0].action, "get");
});

test("escenario 9: timeout del puente en get -> fallback al autenticador nativo", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.get({ publicKey: { challenge: CHALLENGE, rpId: RP_ID, allowCredentials: [] } });
  await tick();

  sandbox.emit({ id: sandbox.lastRequest().id, ok: false, error: { code: "BRIDGE_TIMEOUT", message: "timeout" } });
  const result = await promise;

  assert.equal(result, "native-get");
});

test("escenario 6: cancelacion del usuario -> NotAllowedError (sin fallback)", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.get({ publicKey: { challenge: CHALLENGE, rpId: RP_ID, allowCredentials: [] } });
  await tick();

  sandbox.emit({ id: sandbox.lastRequest().id, ok: false, error: { code: "CANCELLED", message: "cancelado" } });

  await assert.rejects(promise, (error) => error.name === "NotAllowedError");
  assert.equal(sandbox.nativeCalls.length, 0);
});

test("m7: UNLOCK_UNAVAILABLE en get -> NotAllowedError (sin fallback nativo)", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.get({ publicKey: { challenge: CHALLENGE, rpId: RP_ID, allowCredentials: [] } });
  await tick();

  sandbox.emit({
    id: sandbox.lastRequest().id,
    ok: false,
    error: { code: "UNLOCK_UNAVAILABLE", message: "keyring bloqueado" }
  });

  await assert.rejects(promise, (error) => error.name === "NotAllowedError");
  assert.equal(sandbox.nativeCalls.length, 0, "no se reabre el selector nativo para pedir otro PIN");
});

test("m7: UNLOCK_UNAVAILABLE en create -> NotAllowedError (sin fallback nativo)", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.create({
    publicKey: {
      challenge: CHALLENGE,
      rp: { id: RP_ID, name: "Example" },
      user: { id: new Uint8Array([9, 9]), name: "alice", displayName: "Alice" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }]
    }
  });
  await tick();

  sandbox.emit({
    id: sandbox.lastRequest().id,
    ok: false,
    error: { code: "UNLOCK_UNAVAILABLE", message: "keyring bloqueado" }
  });

  await assert.rejects(promise, (error) => error.name === "NotAllowedError");
  assert.equal(sandbox.nativeCalls.length, 0, "no se crea una credencial nativa por error");
});

test("fase 1 intacta: allowCredentials poblado envia 'get' sin discoverable", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.get({
    publicKey: {
      challenge: CHALLENGE,
      rpId: RP_ID,
      allowCredentials: [{ type: "public-key", id: new Uint8Array([1, 2]) }]
    }
  });
  await tick();

  const request = sandbox.lastRequest();
  assert.equal(request.action, "get");
  assert.equal(request.allowCredentials.length, 1);
  assert.equal(request.allowCredentials[0].id, b64([1, 2]));

  sandbox.emit(assertionResponse({ id: request.id }));
  const credential = await promise;
  assert.equal(credential.id, CRED_ID);
});

test("fase 1 intacta: create sigue funcionando", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.create({
    publicKey: {
      challenge: CHALLENGE,
      rp: { id: RP_ID, name: "Example" },
      user: { id: new Uint8Array([9, 9]), name: "alice", displayName: "Alice" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }]
    }
  });
  await tick();

  const request = sandbox.lastRequest();
  assert.equal(request.action, "create");
  assert.equal(request.user.name, "alice");

  sandbox.emit({
    id: request.id,
    ok: true,
    credentialId: CRED_ID,
    clientDataJSON: b64([0x7b, 0x7d]),
    attestationObject: b64([0x00, 0x01])
  });
  const credential = await promise;
  assert.equal(credential.type, "public-key");
  assert.equal(credential.id, CRED_ID);
});

test("escenario 7: ninguna peticion del hook contiene PIN", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.get({ publicKey: { challenge: CHALLENGE, rpId: RP_ID, allowCredentials: [] } });
  await tick();

  const serialized = JSON.stringify(sandbox.posts.map((post) => post.message));
  assert.equal(/pin/i.test(serialized), false);

  sandbox.emit(assertionResponse({ id: sandbox.lastRequest().id }));
  await promise;
});

test("menor 12: una respuesta sin id string no resuelve la peticion pendiente", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.get({
    publicKey: { challenge: CHALLENGE, rpId: RP_ID, allowCredentials: [] }
  });
  await tick();
  const request = sandbox.lastRequest();

  // Respuestas huerfanas: id nulo, numerico o ausente. No deben resolver nada.
  sandbox.emit({ id: null, ok: false, error: { code: "HOST_ERROR", message: "sin id" } });
  await tick();
  sandbox.emit({ id: 42, ok: false, error: { code: "HOST_ERROR", message: "id numerico" } });
  await tick();
  sandbox.emit({ ok: true, credentialId: CRED_ID });
  await tick();

  assert.equal(sandbox.nativeCalls.length, 0, "sin id valido no hay resolucion ni fallback");
  assert.equal(sandbox.posts.length, 1, "solo se emitio la peticion original");

  sandbox.emit(assertionResponse({ id: request.id }));
  const credential = await promise;
  assert.equal(credential.id, CRED_ID);
  assert.equal(sandbox.nativeCalls.length, 0);
});

test("menor 12: una respuesta con id desconocido se ignora", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.get({
    publicKey: { challenge: CHALLENGE, rpId: RP_ID, allowCredentials: [] }
  });
  await tick();

  sandbox.emit({ id: "no-existe", ok: true, credentialId: CRED_ID });
  await tick();
  assert.equal(sandbox.nativeCalls.length, 0);

  sandbox.emit(assertionResponse({ id: sandbox.lastRequest().id }));
  await promise;
  assert.equal(sandbox.nativeCalls.length, 0);
});

/* -------------------------------------------------------------------- *
 * Fase 2: authenticatorSelection (residencia) hacia el host
 * -------------------------------------------------------------------- */

test("fase 2: create propaga residentKey/requireResidentKey/userVerification", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.create({
    publicKey: {
      challenge: CHALLENGE,
      rp: { id: RP_ID, name: "Example" },
      user: { id: new Uint8Array([9, 9]), name: "alice", displayName: "Alice" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: {
        residentKey: "required",
        requireResidentKey: true,
        userVerification: "preferred"
      }
    }
  });
  await tick();

  const request = sandbox.lastRequest();
  assert.equal(request.action, "create");
  assert.equal(request.residentKey, "required", "sin residentKey el host no marca discoverable");
  assert.equal(request.requireResidentKey, true);
  assert.equal(request.userVerification, "preferred");

  sandbox.emit({
    id: request.id,
    ok: true,
    credentialId: CRED_ID,
    clientDataJSON: b64([0x7b, 0x7d]),
    attestationObject: b64([0x00, 0x01])
  });
  await promise;
});

test("fase 2: create sin authenticatorSelection no inventa campos de residencia", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.create({
    publicKey: {
      challenge: CHALLENGE,
      rp: { id: RP_ID, name: "Example" },
      user: { id: new Uint8Array([9, 9]), name: "alice", displayName: "Alice" }
    }
  });
  await tick();

  const request = sandbox.lastRequest();
  assert.equal("residentKey" in request, false);
  assert.equal("requireResidentKey" in request, false);
  assert.equal("userVerification" in request, false);

  sandbox.emit({
    id: request.id,
    ok: true,
    credentialId: CRED_ID,
    clientDataJSON: b64([0x7b, 0x7d]),
    attestationObject: b64([0x00, 0x01])
  });
  await promise;
});

test("fase 2: create ignora valores de residencia fuera del enum WebAuthn", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.create({
    publicKey: {
      challenge: CHALLENGE,
      rp: { id: RP_ID, name: "Example" },
      user: { id: new Uint8Array([9, 9]), name: "alice", displayName: "Alice" },
      authenticatorSelection: { residentKey: "sometimes", userVerification: "maybe" }
    }
  });
  await tick();

  const request = sandbox.lastRequest();
  assert.equal("residentKey" in request, false);
  assert.equal("userVerification" in request, false);

  sandbox.emit({
    id: request.id,
    ok: true,
    credentialId: CRED_ID,
    clientDataJSON: b64([0x7b, 0x7d]),
    attestationObject: b64([0x00, 0x01])
  });
  await promise;
});

test("fase 2: get propaga userVerification al host", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.get({
    publicKey: {
      challenge: CHALLENGE,
      rpId: RP_ID,
      allowCredentials: [{ type: "public-key", id: new Uint8Array([1, 2]) }],
      userVerification: "required"
    }
  });
  await tick();

  assert.equal(sandbox.lastRequest().userVerification, "required");
  sandbox.emit(assertionResponse({ id: sandbox.lastRequest().id }));
  await promise;
});

/* -------------------------------------------------------------------- *
 * invalid-state-fallback: INVALID_STATE hace fallback al nativo
 * -------------------------------------------------------------------- */

test("invalid-state-fallback: create con INVALID_STATE -> fallback nativo (sin reenviar al puente)", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.create({
    publicKey: {
      challenge: CHALLENGE,
      rp: { id: RP_ID, name: "Example" },
      user: { id: new Uint8Array([9, 9]), name: "alice", displayName: "Alice" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }]
    }
  });
  await tick();

  const request = sandbox.lastRequest();
  assert.equal(request.action, "create");

  sandbox.emit({ id: request.id, ok: false, error: { code: "INVALID_STATE", message: "Credential already exists" } });
  const result = await promise;

  assert.equal(result, "native-create");
  assert.equal(sandbox.nativeCalls.length, 1, "se delega al autenticador nativo exactamente una vez");
  assert.equal(sandbox.nativeCalls[0].action, "create");
  assert.equal(sandbox.posts.length, 1, "NO se reenvia la peticion al puente tras el fallback");
});

test("invalid-state-fallback: get con INVALID_STATE -> fallback nativo", async () => {
  const sandbox = buildSandbox();
  const promise = sandbox.credentials.get({
    publicKey: {
      challenge: CHALLENGE,
      rpId: RP_ID,
      allowCredentials: [{ type: "public-key", id: new Uint8Array([1, 2]) }]
    }
  });
  await tick();

  const request = sandbox.lastRequest();
  assert.equal(request.action, "get");

  sandbox.emit({ id: request.id, ok: false, error: { code: "INVALID_STATE", message: "Invalid state" } });
  const result = await promise;

  assert.equal(result, "native-get");
  assert.equal(sandbox.nativeCalls.length, 1);
  assert.equal(sandbox.nativeCalls[0].action, "get");
  assert.equal(sandbox.posts.length, 1, "NO se reenvia la peticion al puente tras el fallback");
});
