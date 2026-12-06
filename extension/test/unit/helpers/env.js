/*
 * Carga los scripts de la extension (IIFE, sin modulos) dentro de un contexto
 * `node:vm` con globals falsos, sin modificar el codigo de produccion.
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { FakeElement } = require("./dom");

const EXTENSION_ROOT = path.resolve(__dirname, "..", "..", "..");

function readScript(name) {
  return fs.readFileSync(path.join(EXTENSION_ROOT, name), "utf8");
}

function runInSandbox(name, globals) {
  // Globals web que los scripts esperan y que Node ya trae: se comparten para
  // que `instanceof`/`TextEncoder` funcionen igual que en el navegador.
  const sandbox = Object.assign({ DOMException, TextEncoder, URL }, globals);
  const context = vm.createContext(sandbox);
  const source = readScript(name);
  vm.runInContext(source, context, { filename: name });
  return context;
}

/** `chrome.runtime.sendMessage` falsa y programable (estilo callback). */
function createRuntime() {
  const runtime = {
    lastError: null,
    messages: [],
    respond: null,
    sendMessage(message, callback) {
      runtime.messages.push(message);
      const respond = runtime.respond;
      if (typeof respond === "function") {
        respond(message, callback, runtime);
      } else if (typeof callback === "function") {
        callback(undefined);
      }
    }
  };
  return runtime;
}

/**
 * `browser.runtime` falsa, estilo promesa (Firefox): `sendMessage` devuelve una
 * promesa e IGNORA cualquier callback. Con esta API, el codigo que use el
 * patron callback se queda colgado, que es justo lo que se quiere detectar.
 */
function createPromiseRuntime() {
  const runtime = {
    messages: [],
    respond: null,
    sendMessage(message) {
      runtime.messages.push(message);
      const respond = runtime.respond;
      if (typeof respond !== "function") {
        return Promise.resolve(undefined);
      }
      return Promise.resolve().then(() => respond(message, runtime));
    }
  };
  return runtime;
}

/**
 * `window` falso: captura postMessage y expone `emit` para simular mensajes.
 *
 * Si se le pasa un `document`, la ventana se enlaza como raiz del arbol
 * (document.parentNode) y sus listeners son nodos reales del fake DOM: asi un
 * evento burbujea hasta ella, igual que en el navegador.
 */
function createPageWindow(origin, document) {
  const node = new FakeElement(document || null, "#window");
  const posts = [];
  node.location = { origin, hostname: new URL(origin).hostname };
  node.postMessage = (message, targetOrigin) => {
    posts.push({ message, targetOrigin });
  };
  if (document) {
    document.parentNode = node;
  }
  function emit(data) {
    for (const entry of (node.listeners.get("message") || []).slice()) {
      entry.listener(data);
    }
  }
  return { window: node, posts, emit };
}

module.exports = {
  EXTENSION_ROOT,
  readScript,
  runInSandbox,
  createRuntime,
  createPromiseRuntime,
  createPageWindow
};
