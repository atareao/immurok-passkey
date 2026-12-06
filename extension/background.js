/*
 * immurok Passkey Bridge — background.
 *
 * Compatible con service worker de Chrome (MV3) y con el event page de
 * Firefox: no toca el DOM, no guarda estado global y responde de forma
 * asincrona devolviendo `true` desde el listener.
 */
"use strict";

const NATIVE_HOST = "es.atareao.immurok.passkey";
const ALLOWED_ACTIONS = ["create", "get"];

function failure(id, code, message) {
  return {
    id: typeof id === "string" ? id : null,
    ok: false,
    error: { code, message }
  };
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
    message.origin.length > 0
  );
}

const msgListener = (typeof browser !== "undefined" && browser.runtime && browser.runtime.onMessage)
  ? browser.runtime.onMessage
  : chrome.runtime.onMessage;
msgListener.addListener((message, _sender, sendResponse) => {
  if (!isValidRequest(message)) {
    sendResponse(failure(message && message.id, "INVALID_REQUEST", "Unsupported bridge request"));
    return false;
  }

  const nativeAPI = (typeof browser !== "undefined" && browser.runtime && browser.runtime.sendNativeMessage)
    ? browser.runtime
    : chrome.runtime;
  try {
    nativeAPI.sendNativeMessage(NATIVE_HOST, message, (response) => {
        const lastError = (typeof browser !== "undefined" && browser.runtime && browser.runtime.lastError)
        ? browser.runtime.lastError
        : chrome.runtime.lastError;
      if (lastError) {
        sendResponse(
          failure(
            message.id,
            "HOST_UNAVAILABLE",
            String(lastError.message || lastError || "Native host is not available")
          )
        );
        return;
      }
      if (typeof response !== "object" || response === null) {
        sendResponse(failure(message.id, "HOST_UNAVAILABLE", "Empty response from the native host"));
        return;
      }
      // El id de correlacion lo manda la extension: se sobrescribe siempre,
      // aunque el host devuelva otro o ninguno.
      response = Object.assign({}, response, { id: message.id });
      sendResponse(response);
    });
  } catch (error) {
    sendResponse(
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
