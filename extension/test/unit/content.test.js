/*
 * Tests del content script (mundo ISOLATED): PinPrompt, CredentialPicker,
 * cancelacion y garantia de que el PIN no cruza a MAIN.
 * Escenarios 1-8 del spec extension.
 */
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {
  runInSandbox,
  createRuntime,
  createPromiseRuntime,
  createPageWindow
} = require("./helpers/env");
const { createDocument, createEvent, findAll, findOne } = require("./helpers/dom");

const ORIGIN = "https://example.test";
const CHALLENGE = "Y2hhbGxlbmdl";
const PIN = "1234";

const CRED_A = {
  credentialId: "Y3JlZC1h",
  rpId: "example.test",
  userHandle: "dXNlci1h",
  userName: "alice",
  userDisplayName: "Alice",
  lastUsedAt: "2026-01-02T10:00:00Z"
};
const CRED_B = {
  credentialId: "Y3JlZC1i",
  rpId: "example.test",
  userHandle: "dXNlci1i",
  userName: "bob",
  userDisplayName: "Bob",
  lastUsedAt: "2026-01-01T10:00:00Z"
};
const CRED_C = {
  credentialId: "Y3JlZC1j",
  rpId: "example.test",
  userHandle: "dXNlci1j",
  userName: "carol",
  userDisplayName: "Carol",
  lastUsedAt: null
};

function flush() {
  return new Promise((resolve) => setImmediate(resolve));
}

function loadContent(globals) {
  runInSandbox("content.js", Object.assign(
    {
      console,
      setTimeout() {
        return 0;
      },
      clearTimeout() {},
      queueMicrotask(listener) {
        listener();
      }
    },
    globals
  ));
}

function setupContent(respond, origin) {
  const pageOrigin = origin || ORIGIN;
  const document = createDocument();
  const page = createPageWindow(pageOrigin, document);
  const runtime = createRuntime();
  runtime.respond = respond || null;
  loadContent({
    window: page.window,
    document,
    location: page.window.location,
    chrome: { runtime }
  });
  return { document, page, runtime, origin: pageOrigin };
}

/** Igual que `setupContent`, pero con un `browser.runtime` promise-based. */
function setupContentPromise(respond, origin) {
  const pageOrigin = origin || ORIGIN;
  const document = createDocument();
  const page = createPageWindow(pageOrigin, document);
  const runtime = createPromiseRuntime();
  runtime.respond = respond || null;
  loadContent({
    window: page.window,
    document,
    location: page.window.location,
    browser: { runtime }
  });
  return { document, page, runtime, origin: pageOrigin };
}

function emitPayload(env, payload) {
  env.page.emit({ source: env.page.window, origin: env.origin, data: { source: "immurok-page", payload } });
}

function discoverableRequest(id, origin) {
  return {
    source: "immurok-page",
    payload: {
      id: id || "req-1",
      action: "discoverable",
      origin: origin || ORIGIN,
      rpId: "example.test",
      challenge: CHALLENGE
    }
  };
}

function dispatchDiscoverable(env, id) {
  env.page.emit({
    source: env.page.window,
    origin: env.origin,
    data: discoverableRequest(id, env.origin)
  });
}

function createPayload(id, overrides) {
  return Object.assign(
    {
      id,
      action: "create",
      origin: ORIGIN,
      rp: { id: "example.test", name: "Example" },
      user: { id: "dXNlcg", name: "alice", displayName: "Alice" },
      challenge: CHALLENGE,
      excludeCredentials: []
    },
    overrides
  );
}

function getPayload(id, overrides) {
  return Object.assign(
    {
      id,
      action: "get",
      origin: ORIGIN,
      rpId: "example.test",
      challenge: CHALLENGE,
      allowCredentials: [{ type: "public-key", id: "Y3JlZC1h" }]
    },
    overrides
  );
}

function shadowRootOf(env) {
  return findOne(env.document.body, (node) => node.isShadowRoot === true);
}

function passwordInput(env) {
  return findOne(env.document.body, (node) => node.tagName === "INPUT" && node.getAttribute("type") === "password");
}

function roleNodes(env, role) {
  return findAll(env.document.body, (node) => node.getAttribute("role") === role);
}

// `textContent` del DOM real no atraviesa shadow roots: se lee el overlay.
function overlayText(env) {
  const root = shadowRootOf(env);
  assert.ok(root, "debe haber un overlay abierto");
  return root.textContent;
}

function buttons(env) {
  return findAll(env.document.body, (node) => node.tagName === "BUTTON");
}

function overlayHosts(env) {
  return findAll(env.document.body, (node) => node.hasAttribute && node.hasAttribute("data-immurok-overlay"));
}

function pressed(node, key) {
  node.dispatchEvent(createEvent("keydown", { key }));
}

function typePin(env, value) {
  const input = passwordInput(env);
  assert.ok(input, "debe existir el input de PIN");
  input.value = value;
  pressed(input, "Enter");
  return input;
}

function replyFor(env, id) {
  const found = env.page.posts.filter((post) => post.message.payload && post.message.payload.id === id);
  assert.ok(found.length > 0, "debe haberse respondido al MAIN world con el id " + id);
  return found[found.length - 1].message.payload;
}

function assertPinNotInMain(env, pin) {
  const serialized = JSON.stringify(env.page.posts.map((post) => post.message));
  assert.equal(serialized.includes(pin), false, "el PIN nunca debe viajar por window.postMessage");
}

function discoverableCalls(env) {
  return env.runtime.messages.filter((message) => message.action === "discoverable");
}

/**
 * Host con proveedor `pin`: el primer `discoverable` (sin PIN) se rechaza con
 * `INVALID_PIN` y solo con PIN se resuelve la lista. Es el flujo que pide la
 * contrasena; con keyring/TPM la lista llega sin PIN (ver el test dedicado).
 */
function pinProviderRespond(credentials, onGet) {
  return (message, callback) => {
    if (message.action === "discoverable") {
      if (message.pin === null || message.pin === undefined) {
        callback({ ok: false, error: { code: "INVALID_PIN", message: "Encrypted store" } });
        return;
      }
      callback({ ok: true, credentials, totalCount: credentials.length });
      return;
    }
    if (message.action === "get") {
      onGet(message, callback);
      return;
    }
    callback({ ok: true });
  };
}

test("escenario 1+7: usernameless completo, PIN solo por runtime.sendMessage", async () => {
  const env = setupContent((message, callback) => {
    if (message.action === "discoverable") {
      if (message.pin === null || message.pin === undefined) {
        callback({ ok: false, error: { code: "INVALID_PIN", message: "Encrypted store" } });
        return;
      }
      callback({ ok: true, credentials: [CRED_A, CRED_B], totalCount: 2 });
      return;
    }
    if (message.action === "get") {
      callback({
        ok: true,
        credentialId: message.credentialId,
        authenticatorData: "YXV0aA",
        signature: "c2ln",
        userHandle: "dXNlcg",
        signCount: 2
      });
      return;
    }
    callback({ ok: false, error: { code: "UNEXPECTED", message: "accion inesperada" } });
  });

  dispatchDiscoverable(env);
  await flush();
  assert.ok(shadowRootOf(env), "el PinPrompt usa Shadow DOM");
  typePin(env, PIN);
  await flush();

  const rounds = discoverableCalls(env);
  assert.equal(rounds.length, 2, "un discoverable sin PIN y otro con el PIN");
  assert.equal(rounds[0].pin, null, "el primer round prueba el proveedor sin PIN");
  assert.equal(rounds[1].pin, PIN);
  assert.equal(rounds[1].origin, ORIGIN);

  const listbox = roleNodes(env, "listbox")[0];
  assert.ok(listbox, "el CredentialPicker debe renderizarse tras listar");
  const options = roleNodes(env, "option");
  assert.equal(options.length, 2);
  assert.equal(options[0].getAttribute("aria-selected"), "true");
  assert.equal(options[1].getAttribute("aria-selected"), "false");

  pressed(listbox, "ArrowDown");
  assert.equal(roleNodes(env, "option")[1].getAttribute("aria-selected"), "true");
  pressed(listbox, "Enter");
  await flush();

  const getCall = env.runtime.messages.find((message) => message.action === "get");
  assert.ok(getCall, "content pide get con la credencial elegida");
  assert.equal(getCall.credentialId, CRED_B.credentialId);
  assert.equal(getCall.pin, PIN);
  assert.equal(getCall.challenge, CHALLENGE);
  assert.equal(getCall.rpId, "example.test");

  const reply = replyFor(env, "req-1");
  assert.equal(reply.ok, true);
  assert.equal(reply.signature, "c2ln");
  assert.equal(overlayHosts(env).length, 0, "el overlay se cierra tras firmar");
  assertPinNotInMain(env, PIN);
});

test("keyring: discoverable sin PIN muestra el picker y no pide PIN", async () => {
  const env = setupContent((message, callback) => {
    if (message.action === "discoverable") {
      // Proveedor keyring/TPM: resuelve la lista aunque no haya PIN.
      callback({ ok: true, credentials: [CRED_A], totalCount: 1 });
      return;
    }
    if (message.action === "get") {
      callback({
        ok: true,
        credentialId: message.credentialId,
        authenticatorData: "YXV0aA",
        signature: "c2ln",
        userHandle: CRED_A.userHandle,
        signCount: 1
      });
      return;
    }
    callback({ ok: false, error: { code: "UNEXPECTED", message: "accion inesperada" } });
  });

  dispatchDiscoverable(env, "req-keyring");
  await flush();

  // (a) Sin proveedor `pin` no se pregunta nada al usuario.
  assert.equal(passwordInput(env), null, "no se pide PIN con keyring/TPM");
  assert.equal(overlayHosts(env).length, 1, "hay un unico overlay: el picker");

  // (b) El picker se monta directamente con la credencial del host.
  const picker = shadowRootOf(env);
  assert.ok(picker, "el CredentialPicker se muestra sin pasar por el PinPrompt");
  assert.match(picker.textContent, /alice/);
  const options = roleNodes(env, "option");
  assert.equal(options.length, 1);
  assert.equal(options[0].getAttribute("aria-selected"), "true");

  // (c) El round enviado al background fue sin PIN.
  const rounds = discoverableCalls(env);
  assert.equal(rounds.length, 1, "un unico discoverable, sin reintento");
  assert.equal(rounds[0].pin, null, "se lista sin PIN");
  assert.equal(rounds[0].origin, ORIGIN);

  // (d) Elegir firma con `get` y tampoco lleva PIN.
  pressed(roleNodes(env, "listbox")[0], "Enter");
  await flush();

  const getCall = env.runtime.messages.find((message) => message.action === "get");
  assert.ok(getCall, "content pide get con la credencial elegida");
  assert.equal(getCall.credentialId, CRED_A.credentialId);
  assert.equal(getCall.pin, null, "el get tampoco lleva PIN");
  assert.equal(getCall.challenge, CHALLENGE);
  assert.equal(getCall.rpId, "example.test");

  const reply = replyFor(env, "req-keyring");
  assert.equal(reply.ok, true);
  assert.equal(reply.signature, "c2ln");
  assert.equal(overlayHosts(env).length, 0, "el overlay se cierra tras firmar");
  assertPinNotInMain(env, PIN);
});

test("escenario 2: CredentialPicker por teclado llega a Bob", async () => {
  const env = setupContent(
    pinProviderRespond([CRED_A, CRED_B, CRED_C], (message, callback) => {
      callback({ ok: true, credentialId: message.credentialId, authenticatorData: "YXV0aA", signature: "c2ln" });
    })
  );

  dispatchDiscoverable(env, "req-kbd");
  await flush();
  typePin(env, PIN);
  await flush();

  const listbox = roleNodes(env, "listbox")[0];
  assert.equal(roleNodes(env, "option").length, 3);
  pressed(listbox, "ArrowDown");
  pressed(listbox, "ArrowDown");
  pressed(listbox, "ArrowUp");
  assert.equal(roleNodes(env, "option")[1].getAttribute("aria-selected"), "true");
  pressed(listbox, "Enter");
  await flush();

  const getCall = env.runtime.messages.find((message) => message.action === "get");
  assert.equal(getCall.credentialId, CRED_B.credentialId, "Enter firma la credencial de Bob");
  assert.equal(overlayHosts(env).length, 0);
});

test("escenario 3: lista vacia muestra el mensaje y solo Cancelar", async () => {
  const env = setupContent(pinProviderRespond([], (message, callback) => callback({ ok: true })));

  dispatchDiscoverable(env, "req-empty");
  await flush();
  typePin(env, PIN);
  await flush();

  assert.equal(roleNodes(env, "option").length, 0);
  const text = overlayText(env);
  assert.match(text, /No se encontraron credenciales para este sitio/);
  const visibleButtons = buttons(env);
  assert.equal(visibleButtons.length, 1, "solo el boton Cancelar");
  assert.ok(visibleButtons[0].getAttribute("aria-label"));

  visibleButtons[0].dispatchEvent(createEvent("click"));
  await flush();
  assert.equal(env.runtime.messages.some((message) => message.action === "cancel"), true);
  assert.equal(replyFor(env, "req-empty").error.code, "CANCELLED");
  assert.equal(overlayHosts(env).length, 0);
});

test("escenario 4: PIN de 3 digitos se rechaza sin llamar al host", async () => {
  const env = setupContent((message, callback) => {
    if (message.action === "discoverable" && (message.pin === null || message.pin === undefined)) {
      callback({ ok: false, error: { code: "INVALID_PIN", message: "Encrypted store" } });
      return;
    }
    throw new Error("no debe llamarse al background con un PIN invalido");
  });

  dispatchDiscoverable(env, "req-short");
  await flush();
  assert.ok(passwordInput(env), "el PinPrompt se abre tras el primer round sin PIN");

  typePin(env, "123");
  await flush();

  const rounds = discoverableCalls(env);
  assert.equal(rounds.length, 1, "el PIN corto no se reenvia al host");
  assert.equal(rounds[0].pin, null, "el unico envio es el round inicial sin PIN");
  assert.equal(JSON.stringify(env.runtime.messages).includes("123"), false, "el PIN corto no sale del content");
  assert.match(overlayText(env), /El PIN debe tener al menos 4 d/);
  assert.ok(passwordInput(env), "el PinPrompt sigue abierto");
});

test("escenario 5: PIN incorrecto reintenta y al tercer fallo cancela", async () => {
  const env = setupContent((message, callback) => {
    if (message.action === "discoverable") {
      callback({ ok: false, error: { code: "INVALID_PIN", message: "PIN incorrecto" } });
      return;
    }
    callback({ ok: true });
  });

  dispatchDiscoverable(env, "req-pin");
  await flush();
  typePin(env, "9999");
  await flush();
  assert.match(overlayText(env), /PIN incorrecto/);
  assert.ok(passwordInput(env), "permite reintentar");

  typePin(env, "9999");
  await flush();
  typePin(env, "9999");
  await flush();

  const rounds = discoverableCalls(env);
  assert.equal(rounds.length, 4, "un round sin PIN y tres con PIN");
  assert.equal(rounds[0].pin, null, "el primer round va sin PIN");
  assert.equal(rounds.filter((message) => message.pin === "9999").length, 3);
  assert.equal(overlayHosts(env).length, 0, "al tercer fallo se cierra");
  assert.equal(env.runtime.messages.some((message) => message.action === "cancel"), true);
  // Menor #6: agotar intentos es un PIN incorrecto, no una cancelacion.
  assert.equal(replyFor(env, "req-pin").error.code, "INVALID_PIN");
  assertPinNotInMain(env, "9999");
});

test("escenario 6: Esc en el PinPrompt cancela y limpia", async () => {
  const env = setupContent((message, callback) => {
    if (message.action === "discoverable" && (message.pin === null || message.pin === undefined)) {
      callback({ ok: false, error: { code: "INVALID_PIN", message: "Encrypted store" } });
      return;
    }
    callback({ ok: true, credentials: [CRED_A, CRED_B], totalCount: 2 });
  });

  dispatchDiscoverable(env, "req-cancel");
  await flush();
  const input = passwordInput(env);
  assert.ok(input, "el PinPrompt esta abierto");
  pressed(input, "Escape");
  await flush();

  const cancelCall = env.runtime.messages.find((message) => message.action === "cancel");
  assert.ok(cancelCall, "notifica Cancel al host");
  assert.equal(cancelCall.origin, ORIGIN);
  assert.equal(replyFor(env, "req-cancel").error.code, "CANCELLED");
  assert.equal(overlayHosts(env).length, 0);
  const rounds = discoverableCalls(env);
  assert.equal(rounds.length, 1, "solo el round inicial, sin PIN");
  assert.equal(rounds[0].pin, null, "Esc cancela antes de enviar ningun PIN");
  assertPinNotInMain(env, PIN);
});

test("escenario 6: Esc en el CredentialPicker cancela", async () => {
  const env = setupContent(pinProviderRespond([CRED_A, CRED_B], (message, callback) => callback({ ok: true })));

  dispatchDiscoverable(env, "req-cancel-2");
  await flush();
  typePin(env, PIN);
  await flush();

  const listbox = roleNodes(env, "listbox")[0];
  pressed(listbox, "Escape");
  await flush();

  assert.equal(env.runtime.messages.some((message) => message.action === "cancel"), true);
  assert.equal(env.runtime.messages.some((message) => message.action === "get"), false);
  assert.equal(replyFor(env, "req-cancel-2").error.code, "CANCELLED");
  assert.equal(overlayHosts(env).length, 0);
});

test("escenario 8: accesibilidad y foco atrapado en los overlays", async () => {
  const env = setupContent(
    pinProviderRespond([CRED_A, CRED_B], (message, callback) => {
      callback({ ok: true, credentialId: message.credentialId, authenticatorData: "YXV0aA", signature: "c2ln" });
    })
  );

  dispatchDiscoverable(env, "req-a11y");
  await flush();

  const describedBy = passwordInput(env).getAttribute("aria-describedby");
  assert.ok(describedBy && describedBy.includes("immurok-pin-error"));
  for (const button of buttons(env)) {
    assert.ok(button.getAttribute("aria-label"), "todo boton lleva aria-label");
  }

  typePin(env, PIN);
  await flush();

  const listbox = roleNodes(env, "listbox")[0];
  assert.equal(listbox.getAttribute("role"), "listbox");
  assert.ok(listbox.getAttribute("aria-activedescendant"));
  for (const option of roleNodes(env, "option")) {
    assert.equal(option.getAttribute("role"), "option");
    assert.ok(["true", "false"].includes(option.getAttribute("aria-selected")));
    assert.ok(option.getAttribute("aria-label"));
  }

  const shadow = shadowRootOf(env);
  const cancelButton = buttons(env).find((button) => /Cancelar/.test(button.getAttribute("aria-label")));
  cancelButton.focus();
  pressed(cancelButton, "Tab");
  assert.equal(shadow.activeElement, listbox, "Tab desde el ultimo foco vuelve al primero");
});

/* -------------------------------------------------------------------- *
 * Auditoria M3: bloqueantes y mayores
 * -------------------------------------------------------------------- */

const KEY_EVENT_TYPES = [
  "keydown",
  "keypress",
  "beforeinput",
  "input",
  "compositionstart",
  "compositionupdate",
  "compositionend",
  "keyup"
];

/** Simula el keylogger de la pagina: listeners de captura y de burbujeo. */
function installPageKeylogger(node, label, seen) {
  for (const type of KEY_EVENT_TYPES) {
    const record = (event) => seen.push({ label, type: event.type });
    node.addEventListener(type, record, true);
    node.addEventListener(type, record);
  }
}

function pressAll(input, key) {
  for (const type of KEY_EVENT_TYPES) {
    input.dispatchEvent(createEvent(type, { key }));
  }
}

test("bloqueante 1: ningun evento del PIN sale del shadow root hacia document", async () => {
  const env = setupContent(
    pinProviderRespond([CRED_A, CRED_B], (message, callback) => {
      callback({ ok: true, credentialId: message.credentialId, authenticatorData: "YXV0aA", signature: "c2ln" });
    })
  );

  dispatchDiscoverable(env, "req-leak");
  await flush();
  const input = passwordInput(env);
  assert.ok(input, "el PinPrompt esta abierto");

  const seen = [];
  // Keylogger de la pagina en todas las fases: ventana, documento y cuerpo.
  installPageKeylogger(env.page.window, "window", seen);
  installPageKeylogger(env.document, "document", seen);
  installPageKeylogger(env.document.documentElement, "html", seen);
  installPageKeylogger(env.document.body, "body", seen);

  let lateShadowListenerCalls = 0;
  shadowRootOf(env).addEventListener("keydown", () => {
    lateShadowListenerCalls += 1;
  });

  for (const digit of ["1", "2", "3", "4"]) {
    pressAll(input, digit);
  }

  assert.deepEqual(seen, [], "la pagina no recibe ningun evento con el PIN");
  assert.equal(lateShadowListenerCalls, 0, "stopImmediatePropagation corta los listeners posteriores");

  // El escudo no rompe la escritura: el PIN se escribe y Enter lo envia.
  const typed = createEvent("keydown", { key: "5" });
  input.dispatchEvent(typed);
  assert.equal(typed.defaultPrevented, false, "stopPropagation no cancela la accion por defecto");

  input.value = PIN;
  pressed(input, "Enter");
  await flush();
  const rounds = discoverableCalls(env);
  assert.equal(rounds.length, 2, "un round sin PIN y otro con el PIN");
  assert.equal(rounds[1].pin, PIN);
  assertPinNotInMain(env, PIN);
});

test("bloqueante 1: los eventos de composicion tampoco llegan a document", async () => {
  const env = setupContent((message, callback) => {
    if (message.action === "discoverable" && (message.pin === null || message.pin === undefined)) {
      callback({ ok: false, error: { code: "INVALID_PIN", message: "Encrypted store" } });
      return;
    }
    callback({ ok: true, credentials: [], totalCount: 0 });
  });

  dispatchDiscoverable(env, "req-compose");
  await flush();
  const input = passwordInput(env);
  assert.ok(input, "el PinPrompt esta abierto");
  const seen = [];
  installPageKeylogger(env.page.window, "window", seen);
  installPageKeylogger(env.document, "document", seen);
  installPageKeylogger(env.document.body, "body", seen);

  for (const type of ["compositionstart", "compositionupdate", "compositionend", "beforeinput", "input"]) {
    input.dispatchEvent(createEvent(type, {}));
  }

  assert.deepEqual(seen, []);
});

test("bloqueante 2: INVALID_PIN en get reabre el PinPrompt y al 3er fallo cancela con INVALID_PIN", async () => {
  const env = setupContent(
    pinProviderRespond([CRED_A, CRED_B], (message, callback) => {
      callback({ ok: false, error: { code: "INVALID_PIN", message: "PIN incorrecto" } });
    })
  );

  dispatchDiscoverable(env, "req-retry");
  await flush();
  typePin(env, PIN);
  await flush();

  for (let attempt = 1; attempt <= 2; attempt += 1) {
    const listbox = roleNodes(env, "listbox")[0];
    assert.ok(listbox, "ronda " + attempt + ": el picker debe estar abierto");
    pressed(listbox, "Enter");
    await flush();

    assert.ok(passwordInput(env), "ronda " + attempt + ": el PinPrompt se reabre tras INVALID_PIN");
    assert.equal(overlayHosts(env).length, 1, "ronda " + attempt + ": un unico overlay vivo");
    assert.match(overlayText(env), /PIN incorrecto/);
    assert.match(overlayText(env), new RegExp("Intento " + attempt + " de 3"));

    typePin(env, PIN);
    await flush();
  }

  // Tercera seleccion: tercer fallo, se agotan los intentos.
  const lastPicker = roleNodes(env, "listbox")[0];
  assert.ok(lastPicker, "el picker esta abierto para el tercer intento");
  pressed(lastPicker, "Enter");
  await flush();

  assert.equal(env.runtime.messages.filter((message) => message.action === "get").length, 3);
  assert.equal(overlayHosts(env).length, 0, "sin overlays huerfanos al agotar intentos");
  const reply = replyFor(env, "req-retry");
  assert.equal(reply.error.code, "INVALID_PIN");
  assert.equal(env.runtime.messages.some((message) => message.action === "cancel"), true);
});

test("bloqueante 2: none de los reintentos firma con nodos desconectados", async () => {
  // El get usernameless solo debe dispararse desde una vista viva.
  const env = setupContent(
    pinProviderRespond([CRED_A], (message, callback) => {
      callback({ ok: false, error: { code: "INVALID_PIN", message: "PIN incorrecto" } });
    })
  );

  dispatchDiscoverable(env, "req-retry-nodes");
  await flush();
  typePin(env, PIN);
  await flush();

  const listbox = roleNodes(env, "listbox")[0];
  pressed(listbox, "Enter");
  await flush();

  // Tras el fallo hay un unico overlay y su input es el que recibe texto.
  const prompt = passwordInput(env);
  assert.ok(prompt, "hay un PinPrompt nuevo");
  prompt.value = PIN;
  pressed(prompt, "Enter");
  await flush();
  const rounds = discoverableCalls(env);
  assert.equal(rounds.length, 3, "round sin PIN, round con PIN y reintento con el PIN nuevo");
  assert.equal(rounds[0].pin, null);
  assert.equal(rounds[2].pin, PIN, "el reintento vuelve a listar con el PIN nuevo");
});

test("mayor 3: con browser.* (promesas) la respuesta llega sin callback", async () => {
  const env = setupContentPromise((message) => {
    if (message.action === "discoverable") {
      if (message.pin === null || message.pin === undefined) {
        return { ok: false, error: { code: "INVALID_PIN", message: "Encrypted store" } };
      }
      return { ok: true, credentials: [CRED_A, CRED_B], totalCount: 2 };
    }
    return {
      ok: true,
      credentialId: message.credentialId,
      authenticatorData: "YXV0aA",
      signature: "c2ln"
    };
  });

  dispatchDiscoverable(env, "req-ff");
  await flush();
  typePin(env, PIN);
  await flush();

  const rounds = discoverableCalls(env);
  assert.equal(rounds.length, 2, "un round sin PIN y otro con el PIN");
  assert.equal(rounds[1].pin, PIN);
  assert.equal(roleNodes(env, "listbox").length, 1, "el picker aparece con la lista promise-based");

  pressed(roleNodes(env, "listbox")[0], "Enter");
  await flush();
  assert.equal(replyFor(env, "req-ff").ok, true);
  assert.equal(overlayHosts(env).length, 0);
});

test("mayor 3: con browser.* el rechazo se reporta como HOST_UNAVAILABLE", async () => {
  const env = setupContentPromise(() => Promise.reject(new Error("host caido")));

  dispatchDiscoverable(env, "req-ff-err");
  await flush();

  assert.equal(passwordInput(env), null, "un rechazo del host no abre el PinPrompt");
  assert.equal(discoverableCalls(env).length, 1, "una unica llamada, sin reintento");
  const reply = replyFor(env, "req-ff-err");
  assert.equal(reply.ok, false);
  assert.equal(reply.error.code, "HOST_UNAVAILABLE");
  assert.match(reply.error.message, /host caido/);
  assert.equal(overlayHosts(env).length, 0);
});

test("mayor 4: create mal formado -> INVALID_REQUEST sin reenviar", async () => {
  const env = setupContent(() => {
    throw new Error("no debe reenviarse una peticion invalida");
  });

  const cases = [
    createPayload("bad-challenge", { challenge: "no-es-base64!" }),
    createPayload("bad-challenge-len", { challenge: "a".repeat(1025) }),
    createPayload("bad-user", { user: { id: "dXNlcg" } }),
    createPayload("bad-user-id", { user: { id: "", name: "alice", displayName: "Alice" } }),
    createPayload("bad-rp", { rp: { id: "example.test", name: 42 } }),
    createPayload("bad-exclude", { excludeCredentials: [{ type: "public-key", id: 7 }] }),
    createPayload("bad-exclude-shape", { excludeCredentials: "nope" })
  ];

  for (const payload of cases) {
    emitPayload(env, payload);
    const reply = replyFor(env, payload.id);
    assert.equal(reply.ok, false, payload.id + " debe rechazarse");
    assert.equal(reply.error.code, "INVALID_REQUEST", payload.id);
  }
  assert.equal(env.runtime.messages.length, 0, "nada invalido llega al background");
});

test("mayor 4: get mal formado -> INVALID_REQUEST sin reenviar", async () => {
  const env = setupContent(() => {
    throw new Error("no debe reenviarse una peticion invalida");
  });

  const cases = [
    getPayload("bad-allow", { allowCredentials: "nope" }),
    getPayload("bad-allow-id", { allowCredentials: [{ type: "public-key", id: 5 }] }),
    getPayload("bad-allow-type", { allowCredentials: [{ type: "sig", id: "Y3JlZA" }] }),
    getPayload("bad-challenge", { challenge: "" }),
    getPayload("bad-challenge-len", { challenge: "a".repeat(1025) }),
    getPayload("bad-many", {
      allowCredentials: Array.from({ length: 65 }, () => ({ type: "public-key", id: "Y3JlZA" }))
    })
  ];

  for (const payload of cases) {
    emitPayload(env, payload);
    assert.equal(replyFor(env, payload.id).error.code, "INVALID_REQUEST", payload.id);
  }
  assert.equal(env.runtime.messages.length, 0);
});

test("mayor 5: rpId no atado al origen -> INVALID_REQUEST", async () => {
  const env = setupContent(() => {
    throw new Error("no debe reenviarse");
  });

  const cases = [
    getPayload("evil-rp", { rpId: "evil.test" }),
    getPayload("tld-rp", { rpId: "test" }),
    createPayload("evil-create", { rp: { id: "evil.test", name: "Evil" } }),
    { id: "evil-discoverable", action: "discoverable", origin: ORIGIN, rpId: "evil.test", challenge: CHALLENGE }
  ];

  for (const payload of cases) {
    emitPayload(env, payload);
    const reply = replyFor(env, payload.id);
    assert.equal(reply.ok, false, payload.id);
    assert.equal(reply.error.code, "INVALID_REQUEST", payload.id);
  }
  assert.equal(env.runtime.messages.length, 0);
});

test("mayor 5: rpId padre del host (sufijo registrable) si se acepta", async () => {
  const subdomain = "https://login.example.test";
  const env = setupContent(
    (message, callback) => {
      callback({ ok: true, credentialId: message.credentialId, authenticatorData: "YXV0aA", signature: "c2ln" });
    },
    subdomain
  );

  emitPayload(env, getPayload("parent-rp", { origin: subdomain, rpId: "example.test" }));
  await flush();
  const forwarded = env.runtime.messages.find((message) => message.action === "get");
  assert.ok(forwarded, "example.test vale para login.example.test");
  assert.equal(forwarded.rpId, "example.test");
  assert.equal(forwarded.origin, subdomain);

  emitPayload(env, createPayload("exact-rp", { origin: subdomain, rp: { id: "login.example.test", name: "Login" } }));
  await flush();
  assert.equal(env.runtime.messages.filter((message) => message.action === "create").length, 1);
});

test("menor 7: con una sola credencial se muestra igualmente el CredentialPicker", async () => {
  const env = setupContent(
    pinProviderRespond([CRED_A], (message, callback) => {
      callback({ ok: true, credentialId: message.credentialId, authenticatorData: "YXV0aA", signature: "c2ln" });
    })
  );

  dispatchDiscoverable(env, "req-single");
  await flush();
  typePin(env, PIN);
  await flush();

  const options = roleNodes(env, "option");
  assert.equal(options.length, 1, "se muestra el picker aunque solo haya una credencial");
  assert.equal(options[0].getAttribute("aria-selected"), "true");
  assert.equal(env.runtime.messages.some((message) => message.action === "get"), false, "no firma sin pedir confirmacion");
});

test("menor 9: por encima del limite de peticiones -> RATE_LIMITED", async () => {
  const env = setupContent((message, callback) => {
    callback({ ok: true, credentialId: message.credentialId });
  });

  for (let index = 0; index < 12; index += 1) {
    emitPayload(env, getPayload("q-" + index));
  }
  assert.equal(env.runtime.messages.length, 12, "las 12 primeras se reenvian");

  emitPayload(env, getPayload("q-blocked"));
  const reply = replyFor(env, "q-blocked");
  assert.equal(reply.ok, false);
  assert.equal(reply.error.code, "RATE_LIMITED");
  assert.equal(env.runtime.messages.length, 12, "la bloqueada no se reenvia");
});

/* -------------------------------------------------------------------- *
 * Fase 2: store cifrado (v2) en create/get clasicos + residentKey
 * -------------------------------------------------------------------- */

test("fase 2: create con store v1 (sin cifrar) responde sin pedir PIN", async () => {
  const env = setupContent((message, callback) => {
    callback({
      ok: true,
      credentialId: "Y3JlZC1h",
      clientDataJSON: "eyJ9",
      attestationObject: "AAE"
    });
  });

  emitPayload(env, createPayload("req-v1"));
  await flush();

  assert.equal(env.runtime.messages.length, 1);
  assert.equal("pin" in env.runtime.messages[0], false, "sin INVALID_PIN no se envia PIN");
  assert.equal(passwordInput(env), null, "no se pregunta el PIN");
  assert.equal(replyFor(env, "req-v1").ok, true);
  assert.equal(env.runtime.messages[0].action, "create");
});

test("fase 2: create con store v2 -> INVALID_PIN -> PinPrompt -> reintento con pin", async () => {
  let calls = 0;
  const env = setupContent((message, callback) => {
    calls += 1;
    if (!message.pin) {
      callback({ ok: false, error: { code: "INVALID_PIN", message: "Encrypted store" } });
      return;
    }
    callback({
      ok: true,
      credentialId: "Y3JlZC1h",
      clientDataJSON: "eyJ9",
      attestationObject: "AAE"
    });
  });

  emitPayload(env, createPayload("req-v2"));
  await flush();

  assert.equal(calls, 1);
  assert.equal("pin" in env.runtime.messages[0], false, "el primer intento va sin PIN");
  assert.ok(passwordInput(env), "el PinPrompt se abre al detectar el store cifrado");
  assert.equal(env.page.posts.length, 0, "no se responde al MAIN world hasta tener el PIN");

  typePin(env, PIN);
  await flush();

  assert.equal(calls, 2);
  const retried = env.runtime.messages[1];
  assert.equal(retried.action, "create");
  assert.equal(retried.id, "req-v2", "se reintenta la MISMA peticion");
  assert.equal(retried.challenge, CHALLENGE);
  assert.deepEqual(retried.rp, { id: "example.test", name: "Example" });
  assert.equal(retried.pin, PIN);
  assert.equal(replyFor(env, "req-v2").ok, true);
  assert.equal(overlayHosts(env).length, 0, "el overlay se cierra tras el exito");
  assertPinNotInMain(env, PIN);
});

test("fase 2: get clasico con store v1 (sin cifrar) responde sin pedir PIN", async () => {
  const env = setupContent((message, callback) => {
    callback({
      ok: true,
      credentialId: message.allowCredentials[0].id,
      authenticatorData: "YXV0aA",
      signature: "c2ln"
    });
  });

  emitPayload(env, getPayload("req-gv1"));
  await flush();

  assert.equal(env.runtime.messages.length, 1);
  assert.equal("pin" in env.runtime.messages[0], false);
  assert.equal(passwordInput(env), null);
  assert.equal(replyFor(env, "req-gv1").ok, true);
});

test("fase 2: get clasico con store v2 -> INVALID_PIN -> PinPrompt -> reintento con pin", async () => {
  const env = setupContent((message, callback) => {
    if (!message.pin) {
      callback({ ok: false, error: { code: "INVALID_PIN", message: "Encrypted store" } });
      return;
    }
    callback({
      ok: true,
      credentialId: message.allowCredentials[0].id,
      authenticatorData: "YXV0aA",
      signature: "c2ln"
    });
  });

  emitPayload(env, getPayload("req-gv2"));
  await flush();
  assert.ok(passwordInput(env), "el PinPrompt se abre para el get clasico");

  typePin(env, PIN);
  await flush();

  const retried = env.runtime.messages[1];
  assert.equal(retried.action, "get");
  assert.equal(retried.pin, PIN);
  assert.deepEqual(retried.allowCredentials, [{ type: "public-key", id: "Y3JlZC1h" }]);
  assert.equal(replyFor(env, "req-gv2").ok, true);
  assert.equal(overlayHosts(env).length, 0);
  assertPinNotInMain(env, PIN);
});

test("fase 2: get clasico agota los 3 intentos -> INVALID_PIN y cancel", async () => {
  const env = setupContent((message, callback) => {
    callback({ ok: false, error: { code: "INVALID_PIN", message: "PIN incorrecto" } });
  });

  emitPayload(env, getPayload("req-gpin"));
  await flush();
  assert.ok(passwordInput(env));

  for (let attempt = 0; attempt < 3; attempt += 1) {
    typePin(env, "9999");
    await flush();
  }

  const gets = env.runtime.messages.filter((message) => message.action === "get");
  assert.equal(gets.length, 4, "un intento sin PIN y tres con PIN");
  assert.equal(replyFor(env, "req-gpin").error.code, "INVALID_PIN");
  assert.equal(env.runtime.messages.some((message) => message.action === "cancel"), true);
  assert.equal(overlayHosts(env).length, 0);
  assertPinNotInMain(env, "9999");
});

test("fase 2: cancelar el PinPrompt de un create clasico responde CANCELLED", async () => {
  const env = setupContent((message, callback) => {
    callback({ ok: false, error: { code: "INVALID_PIN", message: "Encrypted store" } });
  });

  emitPayload(env, createPayload("req-cancel-classic"));
  await flush();
  pressed(passwordInput(env), "Escape");
  await flush();

  assert.equal(replyFor(env, "req-cancel-classic").error.code, "CANCELLED");
  assert.equal(env.runtime.messages.some((message) => message.action === "cancel"), true);
  assert.equal(overlayHosts(env).length, 0);
});

test("fase 2: create propaga residentKey/requireResidentKey/userVerification", async () => {
  const env = setupContent((message, callback) => {
    callback({ ok: true, credentialId: "Y3JlZC1h", clientDataJSON: "eyJ9", attestationObject: "AAE" });
  });

  emitPayload(
    env,
    createPayload("req-rk", {
      residentKey: "required",
      requireResidentKey: true,
      userVerification: "preferred"
    })
  );
  await flush();

  const sent = env.runtime.messages[0];
  assert.equal(sent.residentKey, "required");
  assert.equal(sent.requireResidentKey, true);
  assert.equal(sent.userVerification, "preferred");
});

test("fase 2: residentKey/userVerification invalidos -> INVALID_REQUEST", async () => {
  const env = setupContent(() => {
    throw new Error("no debe reenviarse una peticion invalida");
  });

  const cases = [
    createPayload("bad-rk", { residentKey: "sometimes" }),
    createPayload("bad-rk-type", { residentKey: 7 }),
    createPayload("bad-rrk", { requireResidentKey: "yes" }),
    createPayload("bad-uv", { userVerification: "maybe" }),
    getPayload("bad-uv-get", { userVerification: 1 })
  ];

  for (const payload of cases) {
    emitPayload(env, payload);
    assert.equal(replyFor(env, payload.id).error.code, "INVALID_REQUEST", payload.id);
  }
  assert.equal(env.runtime.messages.length, 0);
});

/* -------------------------------------------------------------------- *
 * Fase 4 (M7): UNLOCK_UNAVAILABLE -> aviso accionable sin PinPrompt
 * -------------------------------------------------------------------- */

/** El aviso visible (no el error de PIN) es el unico nodo role=alert. */
function unlockNotice(env) {
  return roleNodes(env, "alert").find((node) => /No se pudo desbloquear el almac/.test(node.textContent));
}

function assertUnlockNotice(env) {
  const notice = unlockNotice(env);
  assert.ok(notice, "debe mostrarse un aviso accionable (role=alert)");
  assert.match(
    notice.textContent,
    /No se pudo desbloquear el almacén \(keyring\/TPM no disponible\)\. Revisa tu llavero e inténtalo de nuevo\./
  );
  assert.equal(passwordInput(env), null, "no se abre ni se reutiliza el PinPrompt");
  return notice;
}

test("m7: UNLOCK_UNAVAILABLE en discoverable -> aviso, sin PinPrompt y sin reintento", async () => {
  const env = setupContent((message, callback) => {
    callback({ ok: false, error: { code: "UNLOCK_UNAVAILABLE", message: "keyring bloqueado" } });
  });

  dispatchDiscoverable(env, "req-unlock");
  await flush();

  assertUnlockNotice(env);
  const rounds = discoverableCalls(env);
  assert.equal(rounds.length, 1, "no reintenta");
  assert.equal(rounds[0].pin, null, "el aviso llega en el primer round, sin PIN");
  assert.equal(env.runtime.messages.some((message) => message.action === "get"), false, "no firma sin material");
  const reply = replyFor(env, "req-unlock");
  assert.equal(reply.ok, false);
  assert.equal(reply.error.code, "UNLOCK_UNAVAILABLE", "el rejection final es NotAllowedError en inject");
  assertPinNotInMain(env, PIN);
});

test("m7: UNLOCK_UNAVAILABLE en el get del picker -> aviso y rechazo", async () => {
  const env = setupContent(
    pinProviderRespond([CRED_A], (message, callback) => {
      callback({ ok: false, error: { code: "UNLOCK_UNAVAILABLE", message: "TPM ausente" } });
    })
  );

  dispatchDiscoverable(env, "req-unlock-picker");
  await flush();
  typePin(env, PIN);
  await flush();

  pressed(roleNodes(env, "listbox")[0], "Enter");
  await flush();

  assertUnlockNotice(env);
  assert.equal(replyFor(env, "req-unlock-picker").error.code, "UNLOCK_UNAVAILABLE");
  assert.equal(
    discoverableCalls(env).length,
    2,
    "sin PIN-retry: el aviso no vuelve a listar tras el fallo"
  );
  assert.equal(env.runtime.messages.filter((message) => message.action === "get").length, 1);
});

test("m7: UNLOCK_UNAVAILABLE en create clasico -> aviso sin PIN-retry, cerrable", async () => {
  const env = setupContent((message, callback) => {
    callback({ ok: false, error: { code: "UNLOCK_UNAVAILABLE", message: "keyring bloqueado" } });
  });

  emitPayload(env, createPayload("req-unlock-create"));
  await flush();

  assert.equal(env.runtime.messages.length, 1, "solo el intento inicial: no reintenta");
  assert.equal("pin" in env.runtime.messages[0], false, "nunca se envia PIN");
  assertUnlockNotice(env);
  assert.equal(replyFor(env, "req-unlock-create").error.code, "UNLOCK_UNAVAILABLE");

  const dismiss = buttons(env).find((button) => button.getAttribute("aria-label") === "Cerrar aviso");
  assert.ok(dismiss, "el aviso es accionable: tiene boton para cerrarlo");
  dismiss.dispatchEvent(createEvent("click"));
  await flush();
  assert.equal(overlayHosts(env).length, 0, "el aviso se cierra sin dejar overlays colgados");
  assert.equal(env.runtime.messages.filter((message) => message.action === "create").length, 1);
});

test("m7: INVALID_PIN sigue abriendo el PinPrompt y reintentando", async () => {
  const env = setupContent((message, callback) => {
    if (!message.pin) {
      callback({ ok: false, error: { code: "INVALID_PIN", message: "Encrypted store" } });
      return;
    }
    callback({ ok: true, credentialId: "Y3JlZC1h", clientDataJSON: "eyJ9", attestationObject: "AAE" });
  });

  emitPayload(env, createPayload("req-pin-regression"));
  await flush();

  assert.ok(passwordInput(env), "INVALID_PIN mantiene el flujo de PinPrompt");
  assert.equal(unlockNotice(env), undefined, "INVALID_PIN no muestra el aviso de proveedor");

  typePin(env, PIN);
  await flush();

  assert.equal(env.runtime.messages.length, 2, "reintenta la misma peticion con PIN");
  assert.equal(env.runtime.messages[1].pin, PIN);
  assert.equal(replyFor(env, "req-pin-regression").ok, true);
  assert.equal(overlayHosts(env).length, 0);
});
