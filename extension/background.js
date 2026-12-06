/*
 * immurok Passkey Bridge — background.
 *
 * Compatible con service worker de Chrome (MV3) y con el event page de
 * Firefox: no toca el DOM, no guarda estado global y responde de forma
 * asincrona devolviendo `true` desde el listener.
 *
 * Firefox expone `browser.runtime.sendNativeMessage` con promesas (ignora el
 * callback) y Chrome `chrome.runtime.sendNativeMessage` solo con callback. Se
 * detecta el canal y se usa el que corresponde: con el equivocado la peticion
 * se quedaria colgada hasta el timeout del hook.
 */
"use strict";

const NATIVE_HOST = "es.atareao.immurok.passkey";
// `discoverable` lista credenciales residentes; `cancel` avisa al host de que
// el usuario cerro la UI de la extension.
const ALLOWED_ACTIONS = ["create", "get", "discoverable", "cancel"];
// Cotas de lo que la extension reenvia al host nativo. El host revalida; aqui
// se descarta lo que jamas podria ser valido sin molestar al proceso nativo.
const MIN_PIN_LENGTH = 4;
const MAX_PIN_LENGTH = 64;
const MAX_CREDENTIAL_ID_LENGTH = 512;
const PIN_PATTERN = new RegExp("^[0-9]{" + MIN_PIN_LENGTH + "," + MAX_PIN_LENGTH + "}$");
const BASE64URL = /^[A-Za-z0-9_-]+$/;

function failure(id, code, message) {
  return {
    id: typeof id === "string" ? id : null,
    ok: false,
    error: { code, message }
  };
}

/** `pin` es opcional; si viene, tiene que ser numerico y estar acotado. */
function isValidPin(pin) {
  if (pin === undefined || pin === null) {
    return true;
  }
  return typeof pin === "string" && PIN_PATTERN.test(pin);
}

/** `credentialId` es opcional (solo en `get` tras elegir en el picker). */
function isValidCredentialId(credentialId) {
  if (credentialId === undefined || credentialId === null) {
    return true;
  }
  return (
    typeof credentialId === "string" &&
    credentialId.length > 0 &&
    credentialId.length <= MAX_CREDENTIAL_ID_LENGTH &&
    BASE64URL.test(credentialId)
  );
}

function isValidRequest(message) {
  return (
    typeof message === "object" &&
    message !== null &&
    !Array.isArray(message) &&
    typeof message.id === "string" &&
    message.id.length > 0 &&
    ALLOWED_ACTIONS.indexOf(message.action) !== -1 &&
    typeof message.origin === "string" &&
    message.origin.length > 0 &&
    isValidPin(message.pin) &&
    isValidCredentialId(message.credentialId)
  );
}

function runtimeApi() {
  if (typeof browser !== "undefined" && browser.runtime) {
    return browser.runtime;
  }
  return chrome.runtime;
}

/**
 * Canal hacia el host nativo. Firefox (`browser.*`) devuelve promesa e ignora
 * el callback; Chrome (`chrome.*`) solo invoca el callback.
 */
function nativeChannel() {
  if (
    typeof browser !== "undefined" &&
    browser.runtime &&
    typeof browser.runtime.sendNativeMessage === "function"
  ) {
    return { api: browser.runtime, promise: true };
  }
  if (
    typeof chrome !== "undefined" &&
    chrome.runtime &&
    typeof chrome.runtime.sendNativeMessage === "function"
  ) {
    return { api: chrome.runtime, promise: false };
  }
  return null;
}

const msgListener = runtimeApi().onMessage;
msgListener.addListener((message, _sender, sendResponse) => {
  if (!isValidRequest(message)) {
    sendResponse(failure(message && message.id, "INVALID_REQUEST", "Unsupported bridge request"));
    return false;
  }

  const channel = nativeChannel();
  let answered = false;
  const respond = (response) => {
    if (answered) {
      return;
    }
    answered = true;
    sendResponse(response);
  };

  const hostUnavailable = (error) => {
    respond(
      failure(
        message.id,
        "HOST_UNAVAILABLE",
        String((error && error.message) || error || "Native host is not available")
      )
    );
  };

  const hostResponse = (response) => {
    if (typeof response !== "object" || response === null) {
      respond(failure(message.id, "HOST_UNAVAILABLE", "Empty response from the native host"));
      return;
    }
    // El id de correlacion lo manda la extension: se sobrescribe siempre,
    // aunque el host devuelva otro o ninguno.
    respond(Object.assign({}, response, { id: message.id }));
  };

  if (!channel) {
    hostUnavailable(new Error("Native messaging is not available"));
    return false;
  }

  try {
    if (channel.promise) {
      // Firefox: promesa. Un callback aqui no se invocaria nunca.
      channel.api.sendNativeMessage(NATIVE_HOST, message).then(hostResponse, hostUnavailable);
      return true;
    }
    channel.api.sendNativeMessage(NATIVE_HOST, message, (response) => {
      const lastError = channel.api.lastError;
      if (lastError) {
        hostUnavailable(lastError);
        return;
      }
      hostResponse(response);
    });
  } catch (error) {
    respond(
      failure(
        message.id,
        "HOST_INTERNAL",
        String((error && error.message) || error || "Native messaging failed")
      )
    );
    return false;
  }

  return true;
});
