/*
 * immurok Passkey Bridge — hook de WebAuthn en el mundo MAIN.
 *
 * Intercepta navigator.credentials.create/get cuando llega `publicKey`,
 * serializa la peticion en base64url y la envia al content script por
 * window.postMessage. Si el host nativo falla (salvo INVALID_STATE) o no
 * responde en 60 s, delega en el metodo original del navegador.
 *
 * Este fichero NO usa APIs de extension: solo WebAuthn, DOM y postMessage.
 */
(() => {
  "use strict";

  const PAGE_SOURCE = "immurok-page";
  const EXT_SOURCE = "immurok-ext";
  const REQUEST_TIMEOUT_MS = 60000;
  const INJECTED_FLAG = Symbol.for("immurok.passkey.bridge.injected");
  const ACTION_CREATE = "create";
  const ACTION_GET = "get";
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

  const container = navigator.credentials;
  if (!container || container[INJECTED_FLAG]) {
    return;
  }

  const originalCreate =
    typeof container.create === "function" ? container.create.bind(container) : null;
  const originalGet =
    typeof container.get === "function" ? container.get.bind(container) : null;

  if (!originalCreate && !originalGet) {
    return;
  }

  /** id de peticion -> funcion que resuelve la promesa pendiente. */
  const pending = new Map();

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
    const ids = [];
    for (const descriptor of list) {
      const encoded =
        descriptor && typeof descriptor === "object" ? bytesToBase64Url(descriptor.id) : null;
      if (!encoded) {
        // Un descriptor no serializable hace la peticion no manejable: se
        // delega en el navegador en vez de enviar algo distinto al host.
        debug("invalid " + label + " descriptor; delegating to the native authenticator");
        return null;
      }
      ids.push(encoded);
    }
    return ids;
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
    return {
      id: newRequestId(),
      action: ACTION_CREATE,
      origin: PAGE_ORIGIN,
      rp: { id: rpId, name: typeof rp.name === "string" ? rp.name : "" },
      user: { id: userId, name: userName, displayName },
      challenge,
      excludeCredentials
    };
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
    return {
      id: newRequestId(),
      action: ACTION_GET,
      origin: PAGE_ORIGIN,
      rpId,
      challenge,
      allowCredentials
    };
  }

  /* ------------------------------------------------------------------ *
   * Canal con el content script
   * ------------------------------------------------------------------ */

  function errorResponse(id, code, message) {
    return { id, ok: false, error: { code, message } };
  }

  function sendRequest(payload, signal) {
    return new Promise((resolve) => {
      const id = payload.id;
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
        finish(errorResponse(id, "VERIFY_TIMEOUT", "No response from the immurok bridge"));
      }, REQUEST_TIMEOUT_MS);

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

      let finish = typeof payload.id === "string" ? pending.get(payload.id) : undefined;
      if (!finish && (payload.id === null || payload.id === undefined) && pending.size === 1) {
        // El host puede responder con id nulo si no pudo leer el JSON.
        finish = pending.values().next().value;
      }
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

  function buildCredential(action, payload) {
    const rawId = base64UrlToBuffer(payload.rawId || payload.credentialId);
    if (!rawId) {
      throw new Error("invalid rawId");
    }
    const credentialId = (
      typeof payload.rawId === "string" ? payload.rawId : bytesToBase64Url(rawId)
    ).replace(B64URL_PAD, "");
    const type = typeof payload.type === "string" ? payload.type : "public-key";
    const responseData =
      payload.response && typeof payload.response === "object" ? payload.response : {};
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

  function callOriginal(action, options) {
    if (action === ACTION_CREATE && originalCreate) {
      return originalCreate(options);
    }
    if (action === ACTION_GET && originalGet) {
      return originalGet(options);
    }
    return Promise.reject(new TypeError("navigator.credentials is not available"));
  }

  async function handle(action, options) {
    const publicKey = options.publicKey;
    let payload = null;
    try {
      payload = action === ACTION_CREATE ? buildCreateRequest(publicKey) : buildGetRequest(publicKey);
    } catch (_error) {
      payload = null;
    }
    if (!payload) {
      return callOriginal(action, options);
    }

    const response = await sendRequest(payload, options.signal);
    if (response && response.ok === true) {
      try {
        return buildCredential(action, response);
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
        return callOriginal(action, options);
      }
    }

    const code = response && response.error ? response.error.code : undefined;
    if (code === "INVALID_STATE") {
      const message =
        (response.error && response.error.message) ||
        "The authenticator already contains a credential for this account";
      throw new DOMException(message, "InvalidStateError");
    }
    return callOriginal(action, options);
  }

  if (originalCreate) {
    Object.defineProperty(container, "create", {
      value: function create(options) {
        if (!options || typeof options !== "object" || !options.publicKey) {
          return originalCreate(options);
        }
        return handle(ACTION_CREATE, options);
      },
      writable: true,
      enumerable: true,
      configurable: true
    });
  }

  if (originalGet) {
    Object.defineProperty(container, "get", {
      value: function get(options) {
        if (!options || typeof options !== "object" || !options.publicKey) {
          return originalGet(options);
        }
        return handle(ACTION_GET, options);
      },
      writable: true,
      enumerable: true,
      configurable: true
    });
  }

  Object.defineProperty(container, INJECTED_FLAG, {
    value: true,
    writable: false,
    enumerable: false,
    configurable: true
  });
})();
