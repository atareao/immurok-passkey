/*
 * immurok Passkey Bridge — puente en el mundo ISOLATED.
 *
 * Recibe peticiones del hook (mundo MAIN), reescribe `origin` con el valor
 * real de la pagina, las reenvia al background y devuelve la respuesta al
 * mundo MAIN. No expone ninguna API de extension a la pagina.
 *
 * Flujo usernameless: ante un `get` sin allowCredentials (o conditional
 * mediation) el hook manda `discoverable`. Este script muestra el PinPrompt y
 * el CredentialPicker en Shadow DOM, recoge el PIN (que NUNCA cruza a MAIN),
 * lista las credenciales residentes y pide `get` con credentialId + pin.
 */
(() => {
  "use strict";

  const PAGE_SOURCE = "immurok-page";
  const EXT_SOURCE = "immurok-ext";
  const ACTION_CREATE = "create";
  const ACTION_GET = "get";
  const ACTION_DISCOVERABLE = "discoverable";
  const ACTION_CANCEL = "cancel";
  const MAX_ID_LENGTH = 128;
  const RATE_LIMIT_MAX = 12;
  const RATE_LIMIT_WINDOW_MS = 60000;
  const MIN_PIN_LENGTH = 4;
  const MAX_PIN_ATTEMPTS = 3;
  // Con proveedores sin PIN (keyring/TPM) el host responde `UNLOCK_UNAVAILABLE`
  // cuando no tiene el material: no hay PIN que pedir ni reintento posible.
  const UNLOCK_UNAVAILABLE = "UNLOCK_UNAVAILABLE";
  const UNLOCK_NOTICE_TIMEOUT_MS = 10000;
  const UNLOCK_UNAVAILABLE_MESSAGE =
    "No se pudo desbloquear el almacén (keyring/TPM no disponible). Revisa tu llavero e inténtalo de nuevo.";
  // Cotas de validacion: nada que venga del mundo MAIN se reenvia sin acotar.
  const MAX_ORIGIN_LENGTH = 1024;
  const MAX_RP_ID_LENGTH = 253;
  const MAX_CHALLENGE_LENGTH = 1024;
  const MAX_CREDENTIAL_ID_LENGTH = 512;
  const MAX_CREDENTIALS = 64;
  const MAX_TEXT_LENGTH = 256;
  const BASE64URL = /^[A-Za-z0-9_-]+$/;
  const HOST_LABEL = /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$/;
  const HOSTNAME = String(location.hostname || "").toLowerCase();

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

  /**
   * Firefox expone `browser.*` con promesas; Chrome solo `chrome.*` con
   * callback. Llamar con callback a una API promise-based no invoca nunca el
   * callback y la peticion se quedaria colgada hasta el timeout del hook.
   */
  function bridge() {
    if (
      typeof browser !== "undefined" &&
      browser.runtime &&
      typeof browser.runtime.sendMessage === "function"
    ) {
      return { api: browser.runtime, promise: true };
    }
    if (
      typeof chrome !== "undefined" &&
      chrome.runtime &&
      typeof chrome.runtime.sendMessage === "function"
    ) {
      return { api: chrome.runtime, promise: false };
    }
    return null;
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

  function sendToBackground(request, onDone) {
    let settled = false;
    const finish = (response, error) => {
      if (settled) {
        return;
      }
      settled = true;
      onDone(response, error);
    };
    const channel = bridge();
    if (!channel) {
      finish(null, new Error("Extension runtime unavailable"));
      return;
    }
    try {
      if (channel.promise) {
        // Firefox: promesa. Nada de callback: no se invocaria.
        channel.api.sendMessage(request).then(
          (response) => finish(response, null),
          (error) => finish(null, error || new Error("Extension background rejected the request"))
        );
        return;
      }
      channel.api.sendMessage(request, (response) => {
        const error = channel.api.lastError;
        if (error) {
          finish(null, error);
          return;
        }
        finish(response, null);
      });
    } catch (error) {
      finish(null, error);
    }
  }

  /* ------------------------------------------------------------------ *
   * Validacion de lo que llega desde el mundo MAIN
   * ------------------------------------------------------------------ */

  function isBoundedString(value, maxLength, allowEmpty) {
    return (
      typeof value === "string" &&
      value.length <= maxLength &&
      (allowEmpty === true || value.length > 0)
    );
  }

  function isBase64Url(value, maxLength) {
    return isBoundedString(value, maxLength) && BASE64URL.test(value);
  }

  function isRpId(value) {
    if (!isBoundedString(value, MAX_RP_ID_LENGTH)) {
      return false;
    }
    const labels = value.split(".");
    for (const label of labels) {
      if (!HOST_LABEL.test(label)) {
        return false;
      }
    }
    return true;
  }

  /**
   * Un `rpId` solo puede ser el host de la pagina o un sufijo de etiquetas
   * completas: `example.com` vale para `login.example.com`, `evil.com` no.
   * Se exige al menos un punto para no aceptar TLD sueltos (`test`) como
   * sufijo de un subdominio.
   *
   * El host nativo (Rust) sigue siendo la autoridad final: esto solo descarta
   * en el cliente lo que jamas podria ser valido, antes de molestar al host.
   */
  function rpIdBelongsToHost(rpId, hostname) {
    if (typeof rpId !== "string" || rpId.length === 0) {
      return false;
    }
    const host = String(hostname || "").toLowerCase();
    const candidate = rpId.toLowerCase();
    if (candidate === host) {
      return true;
    }
    if (candidate.indexOf(".") === -1) {
      return false;
    }
    return host.length > candidate.length && host.slice(host.length - candidate.length - 1) === "." + candidate;
  }

  function isCredentialDescriptor(value) {
    return (
      isPlainObject(value) &&
      value.type === "public-key" &&
      isBase64Url(value.id, MAX_CREDENTIAL_ID_LENGTH)
    );
  }

  function isCredentialList(value) {
    if (!Array.isArray(value) || value.length > MAX_CREDENTIALS) {
      return false;
    }
    for (const item of value) {
      if (!isCredentialDescriptor(item)) {
        return false;
      }
    }
    return true;
  }

  const RESIDENT_KEY_VALUES = ["required", "preferred", "discouraged"];

  /** Campos opcionales de `authenticatorSelection` que viajan al host. */
  function isOptionalResidentKey(value) {
    return value === undefined || value === null || RESIDENT_KEY_VALUES.indexOf(value) !== -1;
  }

  function isOptionalBoolean(value) {
    return value === undefined || value === null || typeof value === "boolean";
  }

  function validateCreateRequest(payload) {
    const rp = payload.rp;
    const user = payload.user;
    if (!isPlainObject(rp) || !isPlainObject(user)) {
      return false;
    }
    return (
      isRpId(rp.id) &&
      rpIdBelongsToHost(rp.id, HOSTNAME) &&
      isBoundedString(rp.name, MAX_TEXT_LENGTH, true) &&
      isBase64Url(user.id, MAX_CREDENTIAL_ID_LENGTH) &&
      isBoundedString(user.name, MAX_TEXT_LENGTH, true) &&
      isBoundedString(user.displayName, MAX_TEXT_LENGTH, true) &&
      isBase64Url(payload.challenge, MAX_CHALLENGE_LENGTH) &&
      isCredentialList(payload.excludeCredentials) &&
      isOptionalResidentKey(payload.residentKey) &&
      isOptionalBoolean(payload.requireResidentKey) &&
      isOptionalResidentKey(payload.userVerification)
    );
  }

  function validateGetRequest(payload) {
    const allowCredentials =
      payload.allowCredentials === undefined || payload.allowCredentials === null
        ? []
        : payload.allowCredentials;
    return (
      isRpId(payload.rpId) &&
      rpIdBelongsToHost(payload.rpId, HOSTNAME) &&
      isBase64Url(payload.challenge, MAX_CHALLENGE_LENGTH) &&
      isCredentialList(allowCredentials) &&
      isOptionalResidentKey(payload.userVerification)
    );
  }

  function validateDiscoverableRequest(payload) {
    return (
      isRpId(payload.rpId) &&
      rpIdBelongsToHost(payload.rpId, HOSTNAME) &&
      isBase64Url(payload.challenge, MAX_CHALLENGE_LENGTH)
    );
  }

  /* ------------------------------------------------------------------ *
   * Fase 1: create / get con allowCredentials poblado
   * ------------------------------------------------------------------ */

  /**
   * Peticion al background a partir del payload del hook. Solo se copian
   * campos ya validados: nada de MAIN se reenvia tal cual.
   */
  function buildRequest(payload) {
    const request = { id: payload.id, action: payload.action, origin: PAGE_ORIGIN };
    if (payload.action === ACTION_CREATE) {
      request.rp = payload.rp;
      request.user = payload.user;
      request.challenge = payload.challenge;
      request.excludeCredentials = payload.excludeCredentials;
      // Residencia: sin `residentKey`/`requireResidentKey` el host no marca la
      // credencial como discoverable y el picker usernameless queda vacio.
      if (typeof payload.residentKey === "string") {
        request.residentKey = payload.residentKey;
      }
      if (typeof payload.requireResidentKey === "boolean") {
        request.requireResidentKey = payload.requireResidentKey;
      }
      if (typeof payload.userVerification === "string") {
        request.userVerification = payload.userVerification;
      }
    } else {
      request.rpId = payload.rpId;
      request.challenge = payload.challenge;
      request.allowCredentials = payload.allowCredentials;
      if (typeof payload.userVerification === "string") {
        request.userVerification = payload.userVerification;
      }
    }
    return request;
  }

  /**
   * `create`/`get` clasicos. El store del host puede estar cifrado (v2): en ese
   * caso responde `INVALID_PIN` y hay que reenviar la MISMA peticion con `pin`.
   * Si responde OK a la primera (BD v1) no se pregunta nada. El PIN viaja solo
   * por `runtime.sendMessage`, nunca por postMessage.
   */
  function runClassic(payload) {
    closeView();
    const request = buildRequest(payload);
    const session = { id: request.id, pin: null, attempts: 0, finished: false };

    const finish = (response) => {
      session.finished = true;
      session.pin = null;
      closeView();
      reply(response);
    };

    const fail = (code, message) => {
      finish(failure(session.id, code, message));
    };

    const cancel = () => {
      if (session.finished) {
        return;
      }
      session.finished = true;
      session.pin = null;
      closeView();
      const cancelId = (session.id + ":cancel").slice(0, MAX_ID_LENGTH);
      // Fire-and-forget: el host limpia su estado.
      sendToBackground({ id: cancelId, action: ACTION_CANCEL, origin: PAGE_ORIGIN }, () => {});
      reply({
        id: session.id,
        ok: false,
        error: { code: "CANCELLED", message: "The request was cancelled" }
      });
    };

    const showPin = (hint) => {
      closeView();
      const pinView = createPinView({
        cancel,
        submit: (pin) => {
          session.pin = pin;
          attempt();
        }
      });
      activeView = pinView;
      if (hint) {
        pinView.setError(hint);
      }
    };

    /**
     * `UNLOCK_UNAVAILABLE`: el proveedor del host (keyring/TPM) no tiene el
     * material. No se pide PIN, no se reintenta y no se cae a otro proveedor:
     * se avisa y se rechaza (inject lo traduce a NotAllowedError).
     */
    const unlockUnavailable = () => {
      session.finished = true;
      session.pin = null;
      // `showUnlockNotice` cierra la vista viva (PinPrompt incluido) antes de
      // pintar el aviso: nunca queda un overlay huerfano.
      showUnlockNotice();
      reply(failure(session.id, UNLOCK_UNAVAILABLE, UNLOCK_UNAVAILABLE_MESSAGE));
    };

    const onInvalidPin = (message) => {
      if (session.pin === null) {
        // Aun no se ha enviado PIN: el store esta cifrado y hay que pedirlo.
        showPin("");
        return;
      }
      session.pin = null;
      session.attempts += 1;
      if (session.attempts >= MAX_PIN_ATTEMPTS) {
        // Agotar intentos es un PIN incorrecto, no una cancelacion.
        session.finished = true;
        closeView();
        const cancelId = (session.id + ":cancel").slice(0, MAX_ID_LENGTH);
        sendToBackground({ id: cancelId, action: ACTION_CANCEL, origin: PAGE_ORIGIN }, () => {});
        reply({
          id: session.id,
          ok: false,
          error: { code: "INVALID_PIN", message: message || "Incorrect PIN" }
        });
        return;
      }
      showPin(
        "PIN incorrecto. Intento " + session.attempts + " de " + MAX_PIN_ATTEMPTS + "."
      );
    };

    const attempt = () => {
      if (session.finished) {
        return;
      }
      const outgoing = Object.assign({}, request);
      if (session.pin !== null) {
        outgoing.pin = session.pin;
      }
      sendToBackground(outgoing, (response, error) => {
        if (session.finished) {
          return;
        }
        if (error) {
          fail(
            "HOST_UNAVAILABLE",
            String((error && error.message) || error || "Extension background unavailable")
          );
          return;
        }
        if (!isPlainObject(response)) {
          fail("HOST_UNAVAILABLE", "Empty response from the extension background");
          return;
        }
        if (response.ok === true) {
          finish(Object.assign({}, response, { id: session.id }));
          return;
        }
        const code = response.error && response.error.code;
        if (code === "INVALID_PIN") {
          onInvalidPin(response.error && response.error.message);
          return;
        }
        if (code === UNLOCK_UNAVAILABLE) {
          unlockUnavailable();
          return;
        }
        // Cualquier otro error del host se relay tal cual.
        finish(Object.assign({}, response, { id: session.id }));
      });
    };

    attempt();
  }

  /* ------------------------------------------------------------------ *
   * UI en Shadow DOM (aislada de la pagina)
   * ------------------------------------------------------------------ */

  const STYLE = [
    ":host { all: initial; }",
    ".backdrop { position: fixed; inset: 0; z-index: 2147483647; display: flex;",
    "  align-items: center; justify-content: center; padding: 1rem;",
    "  background: rgba(17, 24, 39, 0.55);",
    '  font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }',
    ".panel { box-sizing: border-box; width: min(30rem, 100%); max-height: calc(100vh - 2rem);",
    "  display: flex; flex-direction: column; gap: 0.75rem; padding: 1.25rem;",
    "  background: #ffffff; color: #111827; border-radius: 0.75rem;",
    "  box-shadow: 0 20px 50px rgba(0, 0, 0, 0.35); font-size: 0.95rem; line-height: 1.4; }",
    ".panel h2 { margin: 0; font-size: 1.1rem; }",
    ".panel p { margin: 0; }",
    ".panel input { box-sizing: border-box; width: 100%; padding: 0.6rem 0.7rem;",
    "  font-size: 1.1rem; letter-spacing: 0.2em; border: 1px solid #d1d5db; border-radius: 0.4rem; }",
    ".panel input:focus { outline: 3px solid #2563eb; outline-offset: 1px; }",
    "#immurok-pin-error { min-height: 1.2em; color: #b91c1c; font-size: 0.85rem; }",
    ".list { list-style: none; margin: 0; padding: 0; overflow-y: auto;",
    "  max-height: 16rem; border: 1px solid #e5e7eb; border-radius: 0.5rem; }",
    ".list:focus { outline: 3px solid #2563eb; outline-offset: 1px; }",
    '.list [role="option"] { padding: 0.6rem 0.75rem; cursor: pointer; border-bottom: 1px solid #f3f4f6; }',
    '.list [role="option"]:last-child { border-bottom: 0; }',
    '.list [role="option"][aria-selected="true"] { background: #eff6ff; color: #1d4ed8; font-weight: 600; }',
    ".empty { padding: 0.75rem; background: #f9fafb; border-radius: 0.5rem; color: #4b5563; }",
    ".actions { display: flex; justify-content: flex-end; gap: 0.5rem; margin-top: 0.25rem; }",
    ".actions button { padding: 0.5rem 0.9rem; border-radius: 0.4rem; font-size: 0.9rem; cursor: pointer; }",
    ".actions .primary { background: #2563eb; border: 1px solid #2563eb; color: #ffffff; }",
    ".actions .secondary { background: #ffffff; border: 1px solid #d1d5db; color: #111827; }",
    ".actions button:focus { outline: 3px solid #2563eb; outline-offset: 1px; }",
    // Aviso de proveedor no disponible: abajo y sin telon, no bloquea la pagina.
    ".backdrop.notice { align-items: flex-end; background: transparent; pointer-events: none; }",
    ".backdrop.notice .panel { pointer-events: auto; border-left: 4px solid #b45309; }"
  ].join("\n");

  /** Vista abierta (PinPrompt, CredentialPicker o aviso) o null. */
  let activeView = null;

  /**
   * Eventos que pueden llevar el PIN. Un `keydown`/`input` dentro del shadow
   * root es `composed`: cruzaria el boundary y burbujearia hasta
   * `document`/`window`, donde la pagina podria keyloggear el PIN.
   *
   * Defensa: UNA sola barrera en `window` en fase de captura, registrada al
   * arrancar el content script (document_start), antes que cualquier script de
   * la pagina. `window` es el primer nodo del recorrido en captura, asi que
   * gana tambien a un keylogger con `capture: true` en `window` o `document`.
   *
   * Cuando el evento pertenece a nuestro overlay (el target retargeteado a
   * traves del shadow root cerrado es nuestro host) se ejecuta el `onKey` de
   * la vista activa EXACTAMENTE UNA VEZ y despues se corta con
   * `stopPropagation` + `stopImmediatePropagation`. Cortar la propagacion no
   * cancela la accion por defecto: el usuario sigue escribiendo con
   * normalidad. No hay segunda barrera en el shadow root, para que `onKey`
   * nunca se ejecute dos veces.
   */
  const SHIELDED_EVENTS = [
    "keydown",
    "keypress",
    "beforeinput",
    "input",
    "compositionstart",
    "compositionupdate",
    "compositionend",
    "keyup"
  ];
  const CAPTURE = { capture: true };

  /** Hosts de overlay vivos: reconocen el evento aunque el target venga retargeteado. */
  const overlayHosts = new Set();
  /** Eventos ya tratados por la barrera (evita un segundo `onKey`). */
  const shieldedEvents = new WeakSet();

  /** @param {Event} event */
  function shieldEvent(event) {
    if (!overlayHosts.has(event.target)) {
      // No es nuestro: la pagina sigue recibiendo sus propios eventos.
      return false;
    }
    if (shieldedEvents.has(event)) {
      return true;
    }
    shieldedEvents.add(event);
    const view = activeView;
    if (view && typeof view.onKey === "function") {
      try {
        view.onKey(event);
      } catch (_error) {
        /* la UI nunca debe romper el flujo por un teclazo raro */
      }
    }
    event.stopPropagation();
    if (typeof event.stopImmediatePropagation === "function") {
      event.stopImmediatePropagation();
    }
    return true;
  }

  const windowBarrier = (event) => {
    shieldEvent(event);
  };
  for (const type of SHIELDED_EVENTS) {
    window.addEventListener(type, windowBarrier, CAPTURE);
  }

  function createOverlay() {
    const host = document.createElement("div");
    host.setAttribute("data-immurok-overlay", "");
    // `closed`: la pagina no puede alcanzar la UI ni leer el valor del PIN.
    const root = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = STYLE;
    root.appendChild(style);
    const backdrop = document.createElement("div");
    backdrop.setAttribute("class", "backdrop");
    root.appendChild(backdrop);

    const view = {
      root,
      backdrop,
      destroyed: false,
      /** Logica de teclado de la vista; corre antes de cortar la propagacion. */
      onKey: null
    };

    overlayHosts.add(host);
    const parent = document.body || document.documentElement;
    parent.appendChild(host);

    view.destroy = () => {
      view.destroyed = true;
      overlayHosts.delete(host);
      if (host.parentNode) {
        host.parentNode.removeChild(host);
      }
    };
    return view;
  }

  /** Mantiene el foco dentro del overlay: Tab y Shift+Tab ciclan. */
  function cycleFocus(focusables, root, backwards) {
    const items = focusables.filter((node) => Boolean(node));
    if (items.length === 0) {
      return;
    }
    const current = items.indexOf(root.activeElement);
    let next;
    if (backwards) {
      next = current <= 0 ? items.length - 1 : current - 1;
    } else {
      next = current === -1 || current === items.length - 1 ? 0 : current + 1;
    }
    items[next].focus();
  }

  function createPinView(options) {
    const overlay = createOverlay();
    const panel = document.createElement("section");
    panel.setAttribute("class", "panel");
    panel.setAttribute("role", "dialog");
    panel.setAttribute("aria-modal", "true");
    panel.setAttribute("aria-labelledby", "immurok-pin-title");
    overlay.backdrop.appendChild(panel);

    const title = document.createElement("h2");
    title.id = "immurok-pin-title";
    title.textContent = "Desbloquear credencial immurok";
    panel.appendChild(title);

    const description = document.createElement("p");
    description.id = "immurok-pin-desc";
    description.textContent =
      "Introduce tu PIN para listar las passkeys de este sitio. El PIN se queda dentro de la extension.";
    panel.appendChild(description);

    const input = document.createElement("input");
    input.setAttribute("type", "password");
    input.setAttribute("inputmode", "numeric");
    input.setAttribute("autocomplete", "off");
    input.setAttribute("aria-label", "PIN de immurok");
    input.setAttribute("aria-describedby", "immurok-pin-desc immurok-pin-error");
    panel.appendChild(input);

    const error = document.createElement("p");
    error.id = "immurok-pin-error";
    error.setAttribute("role", "alert");
    error.setAttribute("aria-live", "assertive");
    panel.appendChild(error);

    const actions = document.createElement("div");
    actions.setAttribute("class", "actions");
    panel.appendChild(actions);

    const cancelButton = document.createElement("button");
    cancelButton.setAttribute("type", "button");
    cancelButton.setAttribute("class", "secondary");
    cancelButton.setAttribute("aria-label", "Cancelar y cerrar");
    cancelButton.textContent = "Cancelar";
    actions.appendChild(cancelButton);

    const submitButton = document.createElement("button");
    submitButton.setAttribute("type", "button");
    submitButton.setAttribute("class", "primary");
    submitButton.setAttribute("aria-label", "Desbloquear con PIN");
    submitButton.textContent = "Desbloquear";
    actions.appendChild(submitButton);

    const setError = (message) => {
      error.textContent = message || "";
    };

    const attempt = () => {
      const value = String(input.value || "").trim();
      if (!/^[0-9]+$/.test(value) || value.length < MIN_PIN_LENGTH) {
        setError("El PIN debe tener al menos " + MIN_PIN_LENGTH + " dígitos");
        input.focus();
        return;
      }
      setError("");
      options.submit(value);
    };

    submitButton.addEventListener("click", attempt);
    cancelButton.addEventListener("click", options.cancel);

    const focusables = [input, cancelButton, submitButton];
    overlay.onKey = (event) => {
      if (event.type !== "keydown") {
        return;
      }
      if (event.key === "Escape") {
        event.preventDefault();
        options.cancel();
        return;
      }
      if (event.key === "Tab") {
        event.preventDefault();
        cycleFocus(focusables, overlay.root, event.shiftKey);
        return;
      }
      if (event.key === "Enter") {
        event.preventDefault();
        attempt();
      }
    };
    input.focus();

    // La vista ES el overlay: `activeView.onKey` (la barrera) y la UI comparten
    // objeto, de modo que Enter/Esc/Tab llegan siempre a la vista viva.
    return Object.assign(overlay, {
      setError,
      clear() {
        input.value = "";
      },
      focus() {
        input.focus();
      }
    });
  }

  function formatCredential(credential) {
    const display = credential.userDisplayName || credential.userName || "Credencial";
    const handle =
      credential.userName && credential.userName !== display ? " (" + credential.userName + ")" : "";
    const lastUsed = credential.lastUsedAt ? " — última vez: " + credential.lastUsedAt : "";
    const labelExtra = credential.userName ? ", usuario " + credential.userName : "";
    const labelLastUsed = credential.lastUsedAt ? ", última vez: " + credential.lastUsedAt : "";
    return {
      text: display + handle + lastUsed,
      label: display + labelExtra + labelLastUsed
    };
  }

  function createPickerView(credentials, options) {
    const overlay = createOverlay();
    const panel = document.createElement("section");
    panel.setAttribute("class", "panel");
    panel.setAttribute("role", "dialog");
    panel.setAttribute("aria-modal", "true");
    panel.setAttribute("aria-labelledby", "immurok-picker-title");
    overlay.backdrop.appendChild(panel);

    const title = document.createElement("h2");
    title.id = "immurok-picker-title";
    title.textContent = "Elige una credencial";
    panel.appendChild(title);

    const empty = credentials.length === 0;
    const entries = [];
    let index = 0;

    const list = document.createElement("ul");
    if (empty) {
      const message = document.createElement("p");
      message.setAttribute("class", "empty");
      message.setAttribute("role", "status");
      message.textContent = "No se encontraron credenciales para este sitio";
      panel.appendChild(message);
    } else {
      list.setAttribute("class", "list");
      list.setAttribute("role", "listbox");
      list.setAttribute("aria-label", "Credenciales disponibles para este sitio");
      list.setAttribute("tabindex", "0");
      panel.appendChild(list);
    }

    const applySelection = () => {
      for (let position = 0; position < entries.length; position += 1) {
        entries[position].node.setAttribute("aria-selected", position === index ? "true" : "false");
      }
      if (entries.length > 0) {
        list.setAttribute("aria-activedescendant", entries[index].node.id);
      }
    };

    if (!empty) {
      credentials.forEach((credential, position) => {
        const option = document.createElement("li");
        option.id = "immurok-cred-" + position;
        option.setAttribute("role", "option");
        const formatted = formatCredential(credential);
        option.textContent = formatted.text;
        option.setAttribute("aria-label", formatted.label);
        option.setAttribute("aria-selected", "false");
        option.addEventListener("click", () => options.pick(credential));
        list.appendChild(option);
        entries.push({ node: option, credential });
      });
    }

    const actions = document.createElement("div");
    actions.setAttribute("class", "actions");
    panel.appendChild(actions);

    const cancelButton = document.createElement("button");
    cancelButton.setAttribute("type", "button");
    cancelButton.setAttribute("class", "secondary");
    cancelButton.setAttribute("aria-label", "Cancelar selección");
    cancelButton.textContent = "Cancelar";
    cancelButton.addEventListener("click", options.cancel);
    actions.appendChild(cancelButton);

    const selectCurrent = () => {
      if (entries.length > 0) {
        options.pick(entries[index].credential);
      }
    };

    const focusables = empty ? [cancelButton] : [list, cancelButton];
    overlay.onKey = (event) => {
      if (event.type !== "keydown") {
        return;
      }
      if (event.key === "Escape") {
        event.preventDefault();
        options.cancel();
        return;
      }
      if (event.key === "Tab") {
        event.preventDefault();
        cycleFocus(focusables, overlay.root, event.shiftKey);
        return;
      }
      if (entries.length === 0) {
        return;
      }
      if (event.key === "ArrowDown") {
        event.preventDefault();
        index = (index + 1) % entries.length;
        applySelection();
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        index = (index - 1 + entries.length) % entries.length;
        applySelection();
      } else if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        selectCurrent();
      }
    };

    if (entries.length > 0) {
      applySelection();
      list.focus();
    } else {
      cancelButton.focus();
    }

    return overlay;
  }

  /**
   * Aviso accionable para `UNLOCK_UNAVAILABLE`: con keyring/TPM no hay PIN que
   * pedir, asi que el flujo termina aqui. Se registra como vista activa para
   * que `closeView` lo retire siempre (nueva peticion, exito o cancelacion) y
   * no quede ningun overlay colgado. Se cierra con el boton, con Esc o al
   * vencer el timeout.
   */
  function showUnlockNotice() {
    closeView();
    const overlay = createOverlay();
    overlay.backdrop.setAttribute("class", "backdrop notice");

    const panel = document.createElement("section");
    panel.setAttribute("class", "panel");
    panel.setAttribute("role", "alert");
    panel.setAttribute("aria-live", "assertive");
    panel.setAttribute("aria-labelledby", "immurok-unlock-title");
    overlay.backdrop.appendChild(panel);

    const title = document.createElement("h2");
    title.id = "immurok-unlock-title";
    title.textContent = "No se pudo desbloquear el almacén";
    panel.appendChild(title);

    const description = document.createElement("p");
    description.textContent = UNLOCK_UNAVAILABLE_MESSAGE;
    panel.appendChild(description);

    const actions = document.createElement("div");
    actions.setAttribute("class", "actions");
    panel.appendChild(actions);

    const dismiss = document.createElement("button");
    dismiss.setAttribute("type", "button");
    dismiss.setAttribute("class", "secondary");
    dismiss.setAttribute("aria-label", "Cerrar aviso");
    dismiss.textContent = "Entendido";
    actions.appendChild(dismiss);

    let timer = 0;
    dismiss.addEventListener("click", () => {
      closeView();
    });
    overlay.onKey = (event) => {
      if (event.type === "keydown" && event.key === "Escape") {
        event.preventDefault();
        closeView();
      }
    };
    // `closeView` invoca `clear()`: asi el timeout no dispara sobre una vista
    // ya destruida.
    overlay.clear = () => {
      if (timer) {
        clearTimeout(timer);
        timer = 0;
      }
    };
    dismiss.focus();

    activeView = overlay;
    timer = setTimeout(() => {
      timer = 0;
      if (activeView === overlay) {
        closeView();
      }
    }, UNLOCK_NOTICE_TIMEOUT_MS);
    return overlay;
  }

  function closeView() {
    const view = activeView;
    activeView = null;
    if (!view) {
      return;
    }
    // La vista queda marcada: cualquier callback tardio que conserve la
    // referencia sabe que sus nodos ya estan desconectados.
    view.destroyed = true;
    try {
      if (typeof view.clear === "function") {
        view.clear();
      }
      if (typeof view.destroy === "function") {
        view.destroy();
      }
    } catch (_error) {
      /* ignore */
    }
  }

  /* ------------------------------------------------------------------ *
   * Flujo usernameless (discoverable -> PIN -> picker -> get)
   * ------------------------------------------------------------------ */

  function cancelRequest(session, code, message) {
    session.pin = null;
    session.finished = true;
    closeView();
    const cancelId = (session.id + ":cancel").slice(0, MAX_ID_LENGTH);
    // Fire-and-forget: el host limpia su estado; la pagina recibe la cancelacion.
    sendToBackground({ id: cancelId, action: ACTION_CANCEL, origin: PAGE_ORIGIN }, () => {});
    reply({
      id: session.id,
      ok: false,
      error: {
        code: code || "CANCELLED",
        message: message || "The request was cancelled"
      }
    });
  }

  function runUsernameless(payload) {
    closeView();
    const session = {
      id: payload.id,
      rpId: payload.rpId,
      challenge: payload.challenge,
      pin: null,
      attempts: 0,
      finished: false
    };
    let pinView = null;

    /** Cierra la vista viva y olvida la referencia al PinPrompt. */
    const discardViews = () => {
      closeView();
      pinView = null;
    };

    const failed = (code, message) => {
      session.pin = null;
      session.finished = true;
      discardViews();
      reply({
        id: session.id,
        ok: false,
        error: {
          code: code || "HOST_ERROR",
          message: message || "The immurok bridge could not complete the request"
        }
      });
    };

    /**
     * `UNLOCK_UNAVAILABLE` en `discoverable` o en el `get` posterior: el
     * proveedor no tiene el material, asi que no se pide PIN ni se reintenta.
     * Se cierra la vista, se muestra el aviso y se rechaza (inject ->
     * NotAllowedError).
     */
    const unlockUnavailable = () => {
      session.pin = null;
      session.finished = true;
      discardViews();
      showUnlockNotice();
      reply(failure(session.id, UNLOCK_UNAVAILABLE, UNLOCK_UNAVAILABLE_MESSAGE));
    };

    const cancelled = () => cancelRequest(session);

    const succeeded = (response) => {
      session.pin = null;
      session.finished = true;
      // La respuesta del host solo trae la asercion firmada: nunca la clave.
      discardViews();
      reply(Object.assign({}, response, { id: session.id }));
    };

    const retryPin = (message) => {
      if (session.finished) {
        return;
      }
      session.attempts += 1;
      session.pin = null;
      if (session.attempts >= MAX_PIN_ATTEMPTS) {
        // Agotar intentos es un PIN incorrecto, no una cancelacion del usuario.
        cancelRequest(session, "INVALID_PIN", "Incorrect PIN");
        return;
      }
      const hint = message + " Intento " + session.attempts + " de " + MAX_PIN_ATTEMPTS + ".";
      if (pinView && pinView === activeView && pinView.destroyed !== true) {
        pinView.setError(hint);
        pinView.clear();
        pinView.focus();
        return;
      }
      // La vista anterior ya no existe (el fallo vino del `get` tras cerrar el
      // picker): se reconstruye el PinPrompt en lugar de escribir en nodos
      // desconectados.
      showPin(hint);
    };

    const signWith = (credential) => {
      if (session.finished) {
        return;
      }
      discardViews();
      sendToBackground(
        {
          id: session.id,
          action: ACTION_GET,
          origin: PAGE_ORIGIN,
          rpId: session.rpId,
          challenge: session.challenge,
          credentialId: credential && credential.credentialId,
          pin: session.pin
        },
        (response, error) => {
          if (session.finished) {
            return;
          }
          if (!error && isPlainObject(response) && response.ok === true) {
            succeeded(response);
            return;
          }
          const code = error
            ? "HOST_UNAVAILABLE"
            : response && response.error && response.error.code
              ? response.error.code
              : "HOST_ERROR";
          if (code === "INVALID_PIN") {
            retryPin("PIN incorrecto.");
            return;
          }
          if (code === UNLOCK_UNAVAILABLE) {
            unlockUnavailable();
            return;
          }
          failed(
            code,
            error ? String(error.message || error) : response && response.error && response.error.message
          );
        }
      );
    };

    const showPicker = (list) => {
      // Siempre se pide confirmacion, aunque solo haya una credencial: elegir
      // es decision del usuario y deja rastro visual de quien firma.
      discardViews();
      activeView = createPickerView(list, { pick: signWith, cancel: cancelled });
    };

    const listDiscoverable = (pin) => {
      sendToBackground(
        { id: session.id, action: ACTION_DISCOVERABLE, origin: PAGE_ORIGIN, rpId: session.rpId, pin },
        (response, error) => {
          if (session.finished) {
            return;
          }
          if (error) {
            failed("HOST_UNAVAILABLE", String(error.message || error));
            return;
          }
          if (isPlainObject(response) && response.ok === true) {
            const list = Array.isArray(response.credentials) ? response.credentials : [];
            showPicker(list);
            return;
          }
          const code = response && response.error ? response.error.code : "HOST_ERROR";
          if (code === "INVALID_PIN") {
            if (session.pin === null) {
              // Store cifrado con proveedor `pin`: se pide el PIN sin contar un
              // intento. Con keyring/TPM nunca se llega aqui (el host resuelve sin PIN).
              showPin("");
              return;
            }
            retryPin("PIN incorrecto.");
            return;
          }
          if (code === UNLOCK_UNAVAILABLE) {
            unlockUnavailable();
            return;
          }
          failed(code, response && response.error && response.error.message);
        }
      );
    };

    const showPin = (message) => {
      discardViews();
      pinView = createPinView({
        cancel: cancelled,
        submit: (pin) => {
          session.pin = pin;
          listDiscoverable(pin);
        }
      });
      activeView = pinView;
      if (message) {
        pinView.setError(message);
      }
    };

    listDiscoverable(null);
  }

  /* ------------------------------------------------------------------ *
   * Entrada
   * ------------------------------------------------------------------ */

  function handlePayload(payload) {
    if (payload.action === ACTION_DISCOVERABLE) {
      if (!validateDiscoverableRequest(payload)) {
        reply(failure(payload.id, "INVALID_REQUEST", "Malformed discoverable request"));
        return;
      }
      runUsernameless(payload);
      return;
    }
    const valid =
      payload.action === ACTION_CREATE
        ? validateCreateRequest(payload)
        : validateGetRequest(payload);
    if (!valid) {
      reply(failure(payload.id, "INVALID_REQUEST", "Malformed " + payload.action + " request"));
      return;
    }
    runClassic(payload);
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
      if (
        payload.action !== ACTION_CREATE &&
        payload.action !== ACTION_GET &&
        payload.action !== ACTION_DISCOVERABLE
      ) {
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
      const origin = payload.origin;
      if (
        typeof origin !== "string" ||
        origin.length > MAX_ORIGIN_LENGTH ||
        origin !== PAGE_ORIGIN
      ) {
        reply(
          failure(payload.id, "ORIGIN_NOT_ALLOWED", "Request origin does not match the page origin")
        );
        return;
      }

      // Solo las peticiones validas consumen cuota.
      if (rateLimited(Date.now())) {
        reply(failure(payload.id, "RATE_LIMITED", "Too many requests from this page"));
        return;
      }

      handlePayload(payload);
    },
    false
  );
})();
