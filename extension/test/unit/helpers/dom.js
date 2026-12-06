/*
 * DOM minimo para los tests de `node:test` (sin dependencias).
 *
 * No pretende ser un navegador: solo implementa lo que usan `content.js`
 * (creacion de nodos, Shadow DOM, atributos, listeners con captura/burbujeo y
 * foco) para poder ejercitar la UI en Node.
 *
 * El arbol cuelga de `document` (body -> html -> document) y el shadow root
 * cuelga de su host, igual que en el DOM real: asi un evento `composed`
 * disparado sobre un nodo del shadow root recorrreria host -> body -> document
 * y el test puede comprobar que NO llega.
 */
"use strict";

function createEvent(type, init) {
  const options = init || {};
  const event = {
    type,
    key: options.key,
    shiftKey: Boolean(options.shiftKey),
    // Los eventos de teclado y de composicion son `composed` por defecto: por
    // eso atraviesan el shadow boundary y llegan a la pagina.
    composed: options.composed !== false,
    target: null,
    currentTarget: null,
    defaultPrevented: false,
    propagationStopped: false,
    immediatePropagationStopped: false,
    _path: [],
    preventDefault() {
      event.defaultPrevented = true;
    },
    stopPropagation() {
      event.propagationStopped = true;
    },
    stopImmediatePropagation() {
      event.propagationStopped = true;
      event.immediatePropagationStopped = true;
    },
    composedPath() {
      return event._path.slice();
    }
  };
  return event;
}

function addListener(store, type, listener, options) {
  const key = String(type);
  const capture = options === true || Boolean(options && options.capture);
  const list = store.get(key) || [];
  list.push({ listener, capture });
  store.set(key, list);
}

function removeListener(store, type, listener) {
  const key = String(type);
  const list = store.get(key);
  if (!list) {
    return;
  }
  const index = list.findIndex((entry) => entry.listener === listener);
  if (index !== -1) {
    list.splice(index, 1);
  }
}

/**
 * Invoca los listeners de un nodo. `captureMode === null` = fase AT_TARGET
 * (se ejecutan todos, en orden de registro). `target` es el target
 * retargeteado que ve ese nodo (por encima de un shadow root es el host).
 */
function runListeners(node, event, captureMode, target) {
  const list = node.listeners.get(event.type) || [];
  for (const entry of list.slice()) {
    if (event.immediatePropagationStopped) {
      return;
    }
    if (captureMode !== null && entry.capture !== captureMode) {
      continue;
    }
    event.currentTarget = node;
    event.target = target;
    entry.listener(event);
  }
}

class FakeElement {
  constructor(doc, tagName) {
    this.ownerDocument = doc;
    this.tagName = String(tagName || "").toUpperCase();
    this.children = [];
    this.parentNode = null;
    this.attributes = new Map();
    this.listeners = new Map();
    this.style = {};
    this.shadowRoot = null;
    this.isShadowRoot = false;
    this.activeElement = null;
    this.value = "";
    this.disabled = false;
    this._text = "";
  }

  get textContent() {
    let text = this._text;
    for (const child of this.children) {
      text += child.textContent;
    }
    return text;
  }

  set textContent(value) {
    this._text = value === null || value === undefined ? "" : String(value);
    this.children = [];
  }

  appendChild(child) {
    if (child.parentNode) {
      child.parentNode.removeChild(child);
    }
    child.parentNode = this;
    this.children.push(child);
    return child;
  }

  removeChild(child) {
    const index = this.children.indexOf(child);
    if (index !== -1) {
      this.children.splice(index, 1);
    }
    child.parentNode = null;
    return child;
  }

  remove() {
    if (this.parentNode) {
      this.parentNode.removeChild(this);
    }
  }

  setAttribute(name, value) {
    this.attributes.set(String(name), String(value));
  }

  getAttribute(name) {
    const key = String(name);
    return this.attributes.has(key) ? this.attributes.get(key) : null;
  }

  hasAttribute(name) {
    return this.attributes.has(String(name));
  }

  removeAttribute(name) {
    this.attributes.delete(String(name));
  }

  addEventListener(type, listener, options) {
    addListener(this.listeners, type, listener, options);
  }

  removeEventListener(type, listener) {
    removeListener(this.listeners, type, listener);
  }

  dispatchEvent(event) {
    // Camino de propagacion: target -> ... -> shadow root -> host -> ... -> window.
    const path = [this];
    let node = this.parentNode;
    while (node) {
      path.push(node);
      node = node.parentNode;
    }
    event._path = path;
    // Retargeting: al cruzar un shadow root cerrado, el resto de nodos ve como
    // target el host (es lo que impide a la pagina leer el nodo real).
    const targets = [this];
    for (let index = 1; index < path.length; index += 1) {
      const below = path[index - 1];
      targets[index] = below.isShadowRoot ? below.host : targets[index - 1];
    }
    event.target = this;
    const finish = () => !event.defaultPrevented;

    // Captura: de la raiz hacia el padre del target.
    for (let index = path.length - 1; index >= 1; index -= 1) {
      if (event.propagationStopped) {
        return finish();
      }
      runListeners(path[index], event, true, targets[index]);
    }
    if (event.propagationStopped) {
      return finish();
    }

    // AT_TARGET: captura y burbujeo del propio target.
    runListeners(path[0], event, null, targets[0]);
    if (event.propagationStopped) {
      return finish();
    }

    // Burbujeo.
    for (let index = 1; index < path.length; index += 1) {
      if (event.propagationStopped) {
        break;
      }
      runListeners(path[index], event, false, targets[index]);
    }
    return finish();
  }

  focus() {
    let node = this;
    let innerShadow = null;
    while (node) {
      if (node.isShadowRoot && !innerShadow) {
        innerShadow = node;
      }
      node = node.parentNode;
    }
    if (innerShadow) {
      innerShadow.activeElement = this;
    }
    if (this.ownerDocument) {
      this.ownerDocument.activeElement = this;
    }
  }

  attachShadow() {
    const root = new FakeElement(this.ownerDocument, "#shadow-root");
    root.isShadowRoot = true;
    root.host = this;
    root.activeElement = null;
    // El shadow root cuelga del host: un evento composed lo atraviesa.
    root.parentNode = this;
    this.shadowRoot = root;
    return root;
  }
}

function createDocument() {
  const document = {
    activeElement: null,
    listeners: new Map(),
    documentElement: null,
    body: null,
    // La raiz del arbol: los eventos burbujean hasta aqui.
    parentNode: null,
    isShadowRoot: false,
    shadowRoot: null,
    createElement(tagName) {
      return new FakeElement(document, tagName);
    },
    createTextNode(text) {
      const node = new FakeElement(document, "#text");
      node.textContent = text;
      return node;
    },
    addEventListener(type, listener, options) {
      addListener(document.listeners, type, listener, options);
    },
    removeEventListener(type, listener) {
      removeListener(document.listeners, type, listener);
    }
  };
  document.documentElement = document.createElement("html");
  document.body = document.createElement("body");
  document.documentElement.appendChild(document.body);
  document.documentElement.parentNode = document;
  return document;
}

/** Recorre el arbol incluyendo shadow roots (en orden de documento). */
function* walk(node) {
  yield node;
  if (node.shadowRoot) {
    yield* walk(node.shadowRoot);
  }
  for (const child of node.children || []) {
    yield* walk(child);
  }
}

function findAll(root, predicate) {
  const found = [];
  for (const node of walk(root)) {
    if (predicate(node)) {
      found.push(node);
    }
  }
  return found;
}

function findOne(root, predicate) {
  for (const node of walk(root)) {
    if (predicate(node)) {
      return node;
    }
  }
  return null;
}

module.exports = {
  FakeElement,
  createDocument,
  createEvent,
  walk,
  findAll,
  findOne,
  addListener,
  removeListener
};
