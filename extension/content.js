/*
 * immurok Passkey Bridge — puente en el mundo ISOLATED.
 *
 * Recibe peticiones del hook (mundo MAIN), reescribe `origin` con el valor
 * real de la pagina, las reenvia al background y devuelve la respuesta al
 * mundo MAIN. No expone ninguna API de extension a la pagina.
 */
(() => {
  "use strict";

  const PAGE_SOURCE = "immurok-page";
  const EXT_SOURCE = "immurok-ext";
  const ACTION_CREATE = "create";
  const ACTION_GET = "get";
  const MAX_ID_LENGTH = 128;
  const RATE_LIMIT_MAX = 12;
  const RATE_LIMIT_WINDOW_MS = 60000;

  // Origen opaco (sandbox, data:, about:blank): no hay nada que puentear y
  // el hook de MAIN tampoco se instala. No se registra listener.
  const PAGE_ORIGIN = location.origin;
  if (!PAGE_ORIGIN || PAGE_ORIGIN === "null") {
    return;
  }

  /** Instantes de las peticiones validas reenviadas (ventana deslizante). */
  const recentRequests = [];

  function isPlainObject(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
  }

  function reply(payload) {
    try {
      window.postMessage({ source: EXT_SOURCE, payload }, PAGE_ORIGIN);
    } catch (_error) {
      // Si no se puede responder, el hook agotara su timeout y delegara.
    }
  }

  function rateLimited(now) {
    while (recentRequests.length > 0 && now - recentRequests[0] >= RATE_LIMIT_WINDOW_MS) {
      recentRequests.shift();
    }
    if (recentRequests.length >= RATE_LIMIT_MAX) {
      return true;
    }
    recentRequests.push(now);
    return false;
  }

  function failure(id, code, message) {
    return { id: typeof id === "string" ? id : null, ok: false, error: { code, message } };
  }

  function buildRequest(payload) {
    const request = { id: payload.id, action: payload.action, origin: PAGE_ORIGIN };
    if (payload.action === ACTION_CREATE) {
      request.rp = payload.rp;
      request.user = payload.user;
      request.challenge = payload.challenge;
      request.excludeCredentials = payload.excludeCredentials;
    } else {
      request.rpId = payload.rpId;
      request.challenge = payload.challenge;
      request.allowCredentials = payload.allowCredentials;
    }
    return request;
  }

  function forward(request) {
    try {
      const msgAPI = (typeof browser !== "undefined" && browser.runtime && browser.runtime.sendMessage)
        ? browser.runtime
        : chrome.runtime;
      msgAPI.sendMessage(request, (response) => {
        const lastError = (typeof browser !== "undefined" && browser.runtime && browser.runtime.lastError)
          ? browser.runtime.lastError
          : chrome.runtime.lastError;
        if (lastError) {
          reply(
            failure(
              request.id,
              "HOST_UNAVAILABLE",
              String(lastError.message || lastError || "Extension background unavailable")
            )
          );
          return;
        }
        if (!isPlainObject(response)) {
          reply(
            failure(request.id, "HOST_UNAVAILABLE", "Empty response from the extension background")
          );
          return;
        }
        if (typeof response.id !== "string") {
          response = Object.assign({}, response, { id: request.id });
        }
        reply(response);
      });
    } catch (error) {
      reply(
        failure(
          request.id,
          "HOST_UNAVAILABLE",
          String((error && error.message) || error || "Extension messaging failed")
        )
      );
    }
  }

  window.addEventListener(
    "message",
    (event) => {
      if (event.source !== window) {
        return;
      }
      if (event.origin !== PAGE_ORIGIN) {
        return;
      }
      const data = event.data;
      if (!isPlainObject(data) || data.source !== PAGE_SOURCE) {
        return;
      }
      const payload = data.payload;
      if (!isPlainObject(payload)) {
        return;
      }
      if (payload.action !== ACTION_CREATE && payload.action !== ACTION_GET) {
        return;
      }
      if (
        typeof payload.id !== "string" ||
        payload.id.length === 0 ||
        payload.id.length > MAX_ID_LENGTH
      ) {
        return;
      }

      // No se confia en el origin que envia la pagina: debe coincidir con el
      // documento real y, aun asi, se reescribe antes de reenviarlo.
      if (payload.origin !== PAGE_ORIGIN) {
        reply(
          failure(payload.id, "ORIGIN_NOT_ALLOWED", "Request origin does not match the page origin")
        );
        return;
      }

      // Solo las peticiones validas consumen cuota.
      if (rateLimited(Date.now())) {
        reply(failure(payload.id, "INVALID_REQUEST", "rate limit exceeded"));
        return;
      }

      forward(buildRequest(payload));
    },
    false
  );
})();
