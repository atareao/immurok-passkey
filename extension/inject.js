/*
 * immurok Passkey Bridge — hook de WebAuthn en el mundo MAIN.
 *
 * Intercepta navigator.credentials.create/get cuando llega `publicKey`,
 * serializa la peticion en base64url y la envia al content script por
 * window.postMessage. Si el host nativo falla (salvo INVALID_STATE) delega en
 * el metodo original del navegador; en create un timeout del puente no delega
 * para no duplicar la credencial (posible persistencia con respuesta perdida).
 *
 * `get` sin allowCredentials (o con `mediation:"conditional"`) se trata como
 * usernameless: se pide `discoverable` y el content script (ISOLATED) recoge
 * el PIN y elige la credencial. El PIN nunca pasa por este mundo.
 *
 * Este fichero NO usa APIs de extension: solo WebAuthn, DOM y postMessage.
 */
(() => {
  "use strict";

  // Una sola copia del script por documento, aunque navigator.credentials sea
  // null al arrancar (entonces no hay contenedor donde marcar INJECTED_FLAG).
  const SCRIPT_FLAG = Symbol.for("immurok.passkey.bridge.script");
  if (globalThis[SCRIPT_FLAG]) {
    return;
  }
  globalThis[SCRIPT_FLAG] = true;

  const PAGE_SOURCE = "immurok-page";
  const EXT_SOURCE = "immurok-ext";
  const REQUEST_TIMEOUT_MS = 60000;
  // Un flujo usernameless incluye PIN + seleccion del usuario: se le da mas
  // margen que a una simple firma.
  const USER_INTERACTION_TIMEOUT_MS = 120000;
  const INJECTED_FLAG = Symbol.for("immurok.passkey.bridge.injected");
  const ACTION_CREATE = "create";
  const ACTION_GET = "get";
  const ACTION_DISCOVERABLE = "discoverable";
  const B64URL_PAD = /=+$/;

  // Un documento con origen opaco (sandbox, data:, about:blank) no puede usar
  // WebAuthn de forma util: no se instala el hook y todo delega en el original.
  const PAGE_ORIGIN = location.origin;
  if (!PAGE_ORIGIN || PAGE_ORIGIN === "null") {
    return;
  }

  // Se capturan al arrancar (document_start), antes de que la pagina pueda
  // redefinirlos, para reconstruir la credencial con los prototipos legitimos.
  const CREDENTIAL_PROTOTYPE = capturePrototype("PublicKeyCredential");
  const ATTESTATION_PROTOTYPE = capturePrototype("AuthenticatorAttestationResponse");
  const ASSERTION_PROTOTYPE = capturePrototype("AuthenticatorAssertionResponse");

  /** id de peticion -> funcion que resuelve la promesa pendiente. */
  const pending = new Map();

  // Objetos `options` con una peticion en vuelo: evita que un wrapper de
  // terceros que reenvia la misma llamada a nuestro hook cree un bucle.
  const inFlight = new WeakSet();

  // Referencias a los wrappers instalados y a todos los que hemos creado,
  // para detectar sustituciones y no apilar hooks sobre nosotros mismos.
  let installedCreate = null;
  let installedGet = null;
  const ourWrappers = new WeakSet();

  function readContainer() {
    try {
      const credentials = navigator.credentials;
      return credentials && typeof credentials === "object" ? credentials : null;
    } catch (_error) {
      return null;
    }
  }

  // Si otra copia de este script ya actua en el documento, no se duplica.
  const initialContainer = readContainer();
  if (initialContainer && initialContainer[INJECTED_FLAG]) {
    return;
  }

  function capturePrototype(globalName) {
    try {
      const constructor = globalThis[globalName];
      if (typeof constructor === "function" && constructor.prototype) {
        return constructor.prototype;
      }
    } catch (_error) {
      /* ignore */
    }
    return Object.prototype;
  }

  function debug(message) {
    try {
      console.debug("[immurok-passkey] " + message);
    } catch (_error) {
      /* ignore */
    }
  }

  /* ------------------------------------------------------------------ *
   * base64url (sin padding)
   * ------------------------------------------------------------------ */

  function isArrayBuffer(value) {
    return (
      value instanceof ArrayBuffer ||
      Object.prototype.toString.call(value) === "[object ArrayBuffer]"
    );
  }

  function toBytes(source) {
    if (source instanceof Uint8Array) {
      return source;
    }
    if (ArrayBuffer.isView(source)) {
      return new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
    }
    if (isArrayBuffer(source)) {
      return new Uint8Array(source);
    }
    return null;
  }

  function bytesToBase64Url(source) {
    const bytes = toBytes(source);
    if (!bytes) {
      return null;
    }
    let binary = "";
    const CHUNK = 0x8000;
    for (let offset = 0; offset < bytes.length; offset += CHUNK) {
      binary += String.fromCharCode.apply(null, bytes.subarray(offset, offset + CHUNK));
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(B64URL_PAD, "");
  }

  function base64UrlToBytes(value) {
    if (typeof value !== "string" || value.length === 0) {
      return null;
    }
    try {
      const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
      const remainder = base64.length % 4;
      const padded = remainder === 0 ? base64 : base64 + "=".repeat(4 - remainder);
      const binary = atob(padded);
      const bytes = new Uint8Array(binary.length);
      for (let index = 0; index < binary.length; index += 1) {
        bytes[index] = binary.charCodeAt(index);
      }
      return bytes;
    } catch (_error) {
      return null;
    }
  }

  function base64UrlToBuffer(value) {
    const bytes = base64UrlToBytes(value);
    return bytes ? bytes.buffer : null;
  }

  function stringToBytes(text) {
    if (typeof TextEncoder === "function") {
      return new TextEncoder().encode(text);
    }
    const bytes = new Uint8Array(text.length);
    for (let index = 0; index < text.length; index += 1) {
      bytes[index] = text.charCodeAt(index) & 0xff;
    }
    return bytes;
  }

  /* ------------------------------------------------------------------ *
   * Construccion de peticiones
   * ------------------------------------------------------------------ */

  function newRequestId() {
    if (typeof crypto.randomUUID === "function") {
      return crypto.randomUUID();
    }
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    let hex = "";
    for (let index = 0; index < bytes.length; index += 1) {
      hex += bytes[index].toString(16).padStart(2, "0");
    }
    return hex;
  }

  function serializeCredentialIds(list, label) {
    if (list === undefined || list === null) {
      return [];
    }
    if (!Array.isArray(list)) {
      debug("unsupported " + label + " list; delegating to the native authenticator");
      return null;
    }
    const descriptors = [];
    for (const descriptor of list) {
      if (!descriptor || typeof descriptor !== "object") {
        debug("invalid " + label + " descriptor; delegating to the native authenticator");
        return null;
      }
      if (descriptor.type !== undefined && descriptor.type !== "public-key") {
        // El host solo entiende descriptores public-key: no se envia nada que
        // vaya a rechazar y se delega en el autenticador del navegador.
        debug("unsupported " + label + " descriptor type; delegating to the native authenticator");
        return null;
      }
      const id = bytesToBase64Url(descriptor.id);
      if (!id) {
        debug("invalid " + label + " descriptor; delegating to the native authenticator");
        return null;
      }
      descriptors.push({ type: "public-key", id });
    }
    return descriptors;
  }

  /** `authenticatorSelection` (create) → campos planos que entiende el host. */
  const RESIDENT_KEY_VALUES = ["required", "preferred", "discouraged"];
  const USER_VERIFICATION_VALUES = ["required", "preferred", "discouraged"];

  function readAuthenticatorSelection(publicKey) {
    const selection =
      publicKey.authenticatorSelection && typeof publicKey.authenticatorSelection === "object"
        ? publicKey.authenticatorSelection
        : null;
    const result = {};
    if (!selection) {
      return result;
    }
    // La residencia es lo que hace la credencial discoverable en el host: sin
    // propagarla, el host guarda `discoverable=false` y el picker queda vacio.
    if (
      typeof selection.residentKey === "string" &&
      RESIDENT_KEY_VALUES.indexOf(selection.residentKey) !== -1
    ) {
      result.residentKey = selection.residentKey;
    }
    if (typeof selection.requireResidentKey === "boolean") {
      result.requireResidentKey = selection.requireResidentKey;
    }
    if (
      typeof selection.userVerification === "string" &&
      USER_VERIFICATION_VALUES.indexOf(selection.userVerification) !== -1
    ) {
      result.userVerification = selection.userVerification;
    }
    return result;
  }

  function buildCreateRequest(publicKey) {
    const challenge = bytesToBase64Url(publicKey.challenge);
    if (!challenge) {
      return null;
    }
    const user = publicKey.user && typeof publicKey.user === "object" ? publicKey.user : null;
    const userId = user ? bytesToBase64Url(user.id) : null;
    if (!userId) {
      return null;
    }
    const rp = publicKey.rp && typeof publicKey.rp === "object" ? publicKey.rp : {};
    const rpId = typeof rp.id === "string" && rp.id.length > 0 ? rp.id : location.hostname;
    const userName = typeof user.name === "string" ? user.name : "";
    const displayName =
      typeof user.displayName === "string" && user.displayName.length > 0
        ? user.displayName
        : userName;
    const excludeCredentials = serializeCredentialIds(
      publicKey.excludeCredentials,
      "excludeCredentials"
    );
    if (!excludeCredentials) {
      return null;
    }
    return Object.assign(
      {
        id: newRequestId(),
        action: ACTION_CREATE,
        origin: PAGE_ORIGIN,
        rp: { id: rpId, name: typeof rp.name === "string" ? rp.name : "" },
        user: { id: userId, name: userName, displayName },
        challenge,
        excludeCredentials
      },
      readAuthenticatorSelection(publicKey)
    );
  }

  function buildGetRequest(publicKey) {
    const challenge = bytesToBase64Url(publicKey.challenge);
    if (!challenge) {
      return null;
    }
    const rpId =
      typeof publicKey.rpId === "string" && publicKey.rpId.length > 0
        ? publicKey.rpId
        : location.hostname;
    const allowCredentials = serializeCredentialIds(publicKey.allowCredentials, "allowCredentials");
    if (!allowCredentials) {
      return null;
    }
    const request = {
      id: newRequestId(),
      action: ACTION_GET,
      origin: PAGE_ORIGIN,
      rpId,
      challenge,
      allowCredentials
    };
    if (
      typeof publicKey.userVerification === "string" &&
      USER_VERIFICATION_VALUES.indexOf(publicKey.userVerification) !== -1
    ) {
      request.userVerification = publicKey.userVerification;
    }
    return request;
  }

  /**
   * `get` sin lista de credenciales (usernameless) o con `mediation:"conditional"`.
   * El content script recoge el PIN, lista las credenciales residentes y elige:
   * el hook nunca ve el PIN.
   */
  function isUsernameless(publicKey, options) {
    if (options && options.mediation === "conditional") {
      return true;
    }
    const allow = publicKey.allowCredentials;
    if (allow === undefined || allow === null) {
      return true;
    }
    return Array.isArray(allow) && allow.length === 0;
  }

  function buildDiscoverableRequest(publicKey) {
    const challenge = bytesToBase64Url(publicKey.challenge);
    if (!challenge) {
      return null;
    }
    const rpId =
      typeof publicKey.rpId === "string" && publicKey.rpId.length > 0
        ? publicKey.rpId
        : location.hostname;
    // `challenge` no lo usa el host para listar, pero el content script lo
    // necesita para el `get` posterior con la credencial elegida.
    return {
      id: newRequestId(),
      action: ACTION_DISCOVERABLE,
      origin: PAGE_ORIGIN,
      rpId,
      challenge
    };
  }

  /* ------------------------------------------------------------------ *
   * Canal con el content script
   * ------------------------------------------------------------------ */

  function errorResponse(id, code, message) {
    return { id, ok: false, error: { code, message } };
  }

  function sendRequest(payload, signal, timeoutMs) {
    return new Promise((resolve) => {
      const id = payload.id;
      const timeout = typeof timeoutMs === "number" ? timeoutMs : REQUEST_TIMEOUT_MS;
      let settled = false;

      const finish = (response) => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        if (signal) {
          signal.removeEventListener("abort", onAbort);
        }
        pending.delete(id);
        resolve(response);
      };

      const timer = setTimeout(() => {
        finish(errorResponse(id, "BRIDGE_TIMEOUT", "No response from the immurok bridge"));
      }, timeout);

      const onAbort = () => {
        finish(errorResponse(id, "ABORTED", "The operation was aborted"));
      };

      if (signal) {
        if (signal.aborted) {
          finish(errorResponse(id, "ABORTED", "The operation was aborted"));
          return;
        }
        signal.addEventListener("abort", onAbort, { once: true });
      }

      pending.set(id, finish);
      try {
        window.postMessage({ source: PAGE_SOURCE, payload }, PAGE_ORIGIN);
      } catch (_error) {
        // Sin canal no hay puente: se resuelve con error y el hook delega.
        finish(errorResponse(id, "HOST_UNAVAILABLE", "Could not post the request to the bridge"));
      }
    });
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
      if (!data || typeof data !== "object" || data.source !== EXT_SOURCE) {
        return;
      }
      const payload = data.payload;
      if (!payload || typeof payload !== "object") {
        return;
      }

      // Solo una respuesta con `id` string correlaciona: un id nulo, numerico
      // o ausente se ignora (si no, una respuesta huerfana resolveria la
      // peticion equivocada, o la unica pendiente, por accidente).
      const finish = typeof payload.id === "string" ? pending.get(payload.id) : undefined;
      if (typeof finish !== "function") {
        return;
      }
      finish(payload);
    },
    false
  );

  /* ------------------------------------------------------------------ *
   * Reconstruccion de la credencial
   * ------------------------------------------------------------------ */

  function defineValue(target, name, value) {
    Object.defineProperty(target, name, {
      value,
      writable: false,
      enumerable: false,
      configurable: true
    });
  }

  function buildAttestationResponse(responseData) {
    const clientDataJSON = base64UrlToBuffer(responseData.clientDataJSON);
    const attestationObject = base64UrlToBuffer(responseData.attestationObject);
    if (!clientDataJSON || !attestationObject) {
      throw new Error("incomplete attestation response");
    }
    // El host puede incluir authenticatorData en create (M5); si no viene,
    // getAuthenticatorData() devuelve null como exige la API.
    const authenticatorData = base64UrlToBuffer(responseData.authenticatorData);
    const publicKey = base64UrlToBuffer(responseData.publicKey);
    const algorithm =
      typeof responseData.publicKeyAlgorithm === "number" ? responseData.publicKeyAlgorithm : -7;

    const response = Object.create(ATTESTATION_PROTOTYPE);
    defineValue(response, "clientDataJSON", clientDataJSON);
    defineValue(response, "attestationObject", attestationObject);
    defineValue(response, "getTransports", function getTransports() {
      return [];
    });
    defineValue(response, "getAuthenticatorData", function getAuthenticatorData() {
      return authenticatorData;
    });
    defineValue(response, "getPublicKey", function getPublicKey() {
      return publicKey;
    });
    defineValue(response, "getPublicKeyAlgorithm", function getPublicKeyAlgorithm() {
      return algorithm;
    });
    defineValue(response, "toJSON", function toJSON() {
      return {
        clientDataJSON: bytesToBase64Url(clientDataJSON),
        attestationObject: bytesToBase64Url(attestationObject),
        transports: []
      };
    });
    return response;
  }

  function buildAssertionResponse(responseData) {
    const clientDataJSON = base64UrlToBuffer(responseData.clientDataJSON);
    const authenticatorData = base64UrlToBuffer(responseData.authenticatorData);
    const signature = base64UrlToBuffer(responseData.signature);
    if (!clientDataJSON || !authenticatorData || !signature) {
      throw new Error("incomplete assertion response");
    }
    const userHandle = base64UrlToBuffer(responseData.userHandle);

    const response = Object.create(ASSERTION_PROTOTYPE);
    defineValue(response, "clientDataJSON", clientDataJSON);
    defineValue(response, "authenticatorData", authenticatorData);
    defineValue(response, "signature", signature);
    defineValue(response, "userHandle", userHandle);
    defineValue(response, "toJSON", function toJSON() {
      return {
        clientDataJSON: bytesToBase64Url(clientDataJSON),
        authenticatorData: bytesToBase64Url(authenticatorData),
        signature: bytesToBase64Url(signature),
        userHandle: userHandle ? bytesToBase64Url(userHandle) : null
      };
    });
    return response;
  }

  /**
   * El host de Fase 1 anida la asercion en `response`; el contrato M3 la manda
   * plana y sin `clientDataJSON`. Se aceptan ambas formas y, si falta, se
   * reconstruye el client data con el formato byte-exacto del host
   * (`{"type":"webauthn.get","challenge":…,"origin":…,"crossOrigin":false}`).
   */
  function resolveResponseData(action, payload, request) {
    if (payload.response && typeof payload.response === "object") {
      return payload.response;
    }
    const responseData = {
      clientDataJSON: payload.clientDataJSON,
      attestationObject: payload.attestationObject,
      authenticatorData: payload.authenticatorData,
      signature: payload.signature,
      userHandle: payload.userHandle
    };
    if (action === ACTION_GET && !responseData.clientDataJSON && request) {
      if (typeof request.challenge === "string" && typeof request.origin === "string") {
        const clientData = JSON.stringify({
          type: "webauthn.get",
          challenge: request.challenge,
          origin: request.origin,
          crossOrigin: false
        });
        responseData.clientDataJSON = bytesToBase64Url(stringToBytes(clientData));
      }
    }
    return responseData;
  }

  function buildCredential(action, payload, request) {
    const rawId = base64UrlToBuffer(payload.rawId || payload.credentialId);
    if (!rawId) {
      throw new Error("invalid rawId");
    }
    const credentialId = (
      typeof payload.rawId === "string" ? payload.rawId : bytesToBase64Url(rawId)
    ).replace(B64URL_PAD, "");
    const type = typeof payload.type === "string" ? payload.type : "public-key";
    const responseData = resolveResponseData(action, payload, request);
    const response =
      action === ACTION_CREATE
        ? buildAttestationResponse(responseData)
        : buildAssertionResponse(responseData);

    const credential = Object.create(CREDENTIAL_PROTOTYPE);
    defineValue(credential, "id", credentialId);
    defineValue(credential, "rawId", rawId);
    defineValue(credential, "type", type);
    defineValue(credential, "authenticatorAttachment", "cross-platform");
    defineValue(credential, "response", response);
    defineValue(credential, "getClientExtensionResults", function getClientExtensionResults() {
      return {};
    });
    defineValue(credential, "toJSON", function toJSON() {
      return {
        id: credentialId,
        rawId: credentialId,
        type,
        authenticatorAttachment: "cross-platform",
        clientExtensionResults: {},
        response: response.toJSON()
      };
    });
    return credential;
  }

  /* ------------------------------------------------------------------ *
   * Flujo create/get
   * ------------------------------------------------------------------ */

  function delegate(fallback, options) {
    if (typeof fallback === "function") {
      return fallback(options);
    }
    return Promise.reject(new TypeError("navigator.credentials is not available"));
  }

  async function handle(action, options, fallback) {
    // Un wrapper de terceros reenvia la misma llamada a otro de nuestros
    // wrappers: se delega sin volver a enviar al puente.
    if (inFlight.has(options)) {
      return delegate(fallback, options);
    }

    const publicKey = options.publicKey;
    const usernameless = action === ACTION_GET && isUsernameless(publicKey, options);
    let payload = null;
    try {
      if (action === ACTION_CREATE) {
        payload = buildCreateRequest(publicKey);
      } else if (usernameless) {
        payload = buildDiscoverableRequest(publicKey);
      } else {
        payload = buildGetRequest(publicKey);
      }
    } catch (_error) {
      payload = null;
    }
    if (!payload) {
      return delegate(fallback, options);
    }

    let response;
    inFlight.add(options);
    try {
      response = await sendRequest(
        payload,
        options.signal,
        usernameless ? USER_INTERACTION_TIMEOUT_MS : REQUEST_TIMEOUT_MS
      );
      if (response && response.ok === true) {
        try {
          return buildCredential(action, response, payload);
        } catch (_error) {
          if (action === ACTION_CREATE) {
            // El host ya persistio la credencial: un fallback crearia otra.
            throw new DOMException(
              "Immurok credential could not be reconstructed",
              "UnknownError"
            );
          }
          // En get el host solo incremento su contador local; no hay credencial
          // nueva que duplicar y el fallback es seguro.
          return delegate(fallback, options);
        }
      }

      const code = response && response.error ? response.error.code : undefined;
      if (code === "INVALID_STATE") {
        const message =
          (response.error && response.error.message) ||
          "The authenticator already contains a credential for this account";
        throw new DOMException(message, "InvalidStateError");
      }
      if (code === "UNLOCK_UNAVAILABLE") {
        // El proveedor de desbloqueo del host (keyring/TPM) no tiene el
        // material: ni la extension ni el selector nativo lo pueden aportar.
        // Se rechaza sin fallback para no reabrir la peticion de PIN.
        throw new DOMException(
          "The immurok unlock provider is not available",
          "NotAllowedError"
        );
      }
      if (code === "CANCELLED" || code === "INVALID_PIN") {
        // El usuario cerro la UI o agoto los intentos de PIN: no se reabre el
        // selector nativo, que volveria a preguntar lo mismo.
        throw new DOMException(
          code === "INVALID_PIN" ? "Incorrect PIN" : "The request was cancelled",
          "NotAllowedError"
        );
      }
      if (action === ACTION_CREATE && code === "BRIDGE_TIMEOUT") {
        // El host pudo persistir y perderse la respuesta: un fallback crearia
        // una segunda credencial en el autenticador del navegador.
        throw new DOMException("No response from the immurok bridge", "NotAllowedError");
      }
      return delegate(fallback, options);
    } finally {
      // Cubre tambien el fallback encadenado: si un wrapper de terceros
      // reenvia la misma `options` a nuestro hook, el guard de arriba corta.
      inFlight.delete(options);
    }
  }

  /* ------------------------------------------------------------------ *
   * Instalacion y reenganche
   * ------------------------------------------------------------------ */

  function defineHook(container, name, wrapper) {
    try {
      Object.defineProperty(container, name, {
        value: wrapper,
        writable: true,
        enumerable: true,
        configurable: true
      });
      return true;
    } catch (_error) {
      // Propiedad no configurable: no se puede reemplazar sin romper a nadie.
      return false;
    }
  }

  function markContainer(container) {
    if (container[INJECTED_FLAG]) {
      return;
    }
    try {
      Object.defineProperty(container, INJECTED_FLAG, {
        value: true,
        writable: false,
        enumerable: false,
        configurable: true
      });
    } catch (_error) {
      /* ignore */
    }
  }

  /**
   * (Re)instala los wrappers sobre el navigator.credentials vigente.
   *
   * Idempotente: si el metodo actual ya es nuestro wrapper no se apila otro.
   * Si un tercero (p. ej. Bitwarden) lo sustituyo, su version queda capturada
   * en el closure del wrapper como fallback de ese ciclo.
   */
  function install() {
    try {
      const container = readContainer();
      if (!container) {
        return;
      }
      const currentCreate = typeof container.create === "function" ? container.create : null;
      const currentGet = typeof container.get === "function" ? container.get : null;
      if (!currentCreate && !currentGet) {
        return;
      }

      if (
        currentCreate &&
        currentCreate !== installedCreate &&
        !ourWrappers.has(currentCreate)
      ) {
        const fallbackCreate = currentCreate.bind(container);
        const wrapper = function create(options) {
          if (!options || typeof options !== "object" || !options.publicKey) {
            return delegate(fallbackCreate, options);
          }
          return handle(ACTION_CREATE, options, fallbackCreate);
        };
        ourWrappers.add(wrapper);
        if (defineHook(container, "create", wrapper)) {
          installedCreate = wrapper;
        }
      }

      if (currentGet && currentGet !== installedGet && !ourWrappers.has(currentGet)) {
        const fallbackGet = currentGet.bind(container);
        const wrapper = function get(options) {
          if (!options || typeof options !== "object" || !options.publicKey) {
            return delegate(fallbackGet, options);
          }
          return handle(ACTION_GET, options, fallbackGet);
        };
        ourWrappers.add(wrapper);
        if (defineHook(container, "get", wrapper)) {
          installedGet = wrapper;
        }
      }

      markContainer(container);
    } catch (_error) {
      // Un ciclo fallido no debe romper la pagina: el siguiente reintenta.
    }
  }

  function reassert() {
    install();
  }

  function scheduleReassert() {
    try {
      if (typeof queueMicrotask === "function") {
        queueMicrotask(reassert);
      }
    } catch (_error) {
      /* ignore */
    }
    try {
      if (typeof setTimeout === "function") {
        setTimeout(reassert, 0);
        setTimeout(reassert, 250);
        setTimeout(reassert, 2000);
      }
    } catch (_error) {
      /* ignore */
    }
    try {
      if (
        typeof document !== "undefined" &&
        document &&
        typeof document.addEventListener === "function"
      ) {
        document.addEventListener("DOMContentLoaded", reassert, { once: true });
        document.addEventListener("visibilitychange", reassert);
      }
    } catch (_error) {
      /* ignore */
    }
    try {
      if (typeof window !== "undefined" && window && typeof window.addEventListener === "function") {
        window.addEventListener("load", reassert, { once: true });
        window.addEventListener("focus", reassert);
      }
    } catch (_error) {
      /* ignore */
    }
  }

  install();
  scheduleReassert();
})();
