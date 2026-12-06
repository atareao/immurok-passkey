/*
 * immurok Passkey Bridge — harness manual.
 *
 * Pagina de prueba para http://localhost. Ejercita navigator.credentials
 * contra el puente y muestra en pantalla si la credencial la genero el host
 * nativo o el autenticador del navegador (fallback).
 *
 * Sin dependencias, sin CDN, sin JS inline.
 */
(() => {
  "use strict";

  const STORAGE_KEY = "immurok.harness.credentialId";
  const RP_NAME = "immurok Harness";
  const USER_NAME = "lorenzo";
  const USER_DISPLAY_NAME = "Lorenzo";
  const TIMEOUT_MS = 60000;
  const DIAG_ID = "harness-diag-1";
  const DIAG_TIMEOUT_MS = 3000;
  // Firma del wrapper que instala inject.js: el refactor a fallback por closure
  // dejo el hook como `handle(ACTION_CREATE, options, fallbackCreate)`.
  const OUR_HOOK_PATTERN = /handle\(\s*ACTION_(?:CREATE|GET)/;

  const rpId = location.hostname;
  const origin = location.origin;
  const userId = new TextEncoder().encode("immurok-harness-user");

  const logElement = document.getElementById("log");
  const registerButton = document.getElementById("register");
  const authenticateButton = document.getElementById("authenticate");
  const clearButton = document.getElementById("clear");
  const forgetButton = document.getElementById("forget");
  const excludeCheckbox = document.getElementById("exclude");
  const residentCheckbox = document.getElementById("resident");
  const metaOrigin = document.getElementById("meta-origin");
  const metaRp = document.getElementById("meta-rp");
  const metaCredential = document.getElementById("meta-credential");

  /** Respuestas crudas del puente que la pagina ve por postMessage. */
  const bridgeEvents = [];

  /* ------------------------------------------------------------------ *
   * Utilidades
   * ------------------------------------------------------------------ */

  function appendLine(text, variant) {
    const line = document.createElement("span");
    line.className = variant ? "line " + variant : "line";
    line.textContent = text;
    logElement.appendChild(line);
    logElement.scrollTop = logElement.scrollHeight;
  }

  function appendRaw(value) {
    appendLine("  " + JSON.stringify(value), "muted");
  }

  function randomChallenge() {
    const challenge = new Uint8Array(32);
    crypto.getRandomValues(challenge);
    return challenge;
  }

  function bytesToBase64Url(source) {
    let bytes;
    if (source instanceof Uint8Array) {
      bytes = source;
    } else if (ArrayBuffer.isView(source)) {
      bytes = new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
    } else if (source instanceof ArrayBuffer) {
      bytes = new Uint8Array(source);
    } else {
      return null;
    }
    let binary = "";
    for (let index = 0; index < bytes.length; index += 1) {
      binary += String.fromCharCode(bytes[index]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function base64UrlToBytes(value) {
    const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
    const remainder = base64.length % 4;
    const padded = remainder === 0 ? base64 : base64 + "=".repeat(4 - remainder);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index);
    }
    return bytes;
  }

  function nextTask() {
    return new Promise((resolve) => setTimeout(resolve, 0));
  }

  function describeError(error) {
    if (error instanceof DOMException) {
      return error.name + ": " + error.message;
    }
    if (error && typeof error.message === "string") {
      return error.message;
    }
    return String(error);
  }

  function bridgeSummary(since) {
    const seen = bridgeEvents.slice(since);
    if (seen.length === 0) {
      return {
        kind: "none",
        text: "sin respuesta del puente (extension/content script no activos o timeout de 60 s)"
      };
    }
    const last = seen[seen.length - 1];
    if (last && last.ok === true) {
      return { kind: "bridge", text: "credencial generada por el puente (host nativo)" };
    }
    const code = last && last.error ? last.error.code : "desconocido";
    return { kind: "fallback", text: "fallback al autenticador del navegador (host: " + code + ")" };
  }

  function reportBridge(since) {
    const summary = bridgeSummary(since);
    const variant = summary.kind === "bridge" ? "ok" : summary.kind === "fallback" ? "warn" : "err";
    appendLine("-> " + summary.text, variant);
    const seen = bridgeEvents.slice(since);
    for (const event of seen) {
      appendRaw(event);
    }
    return summary;
  }

  function storeCredentialId(id) {
    if (!id) {
      localStorage.removeItem(STORAGE_KEY);
    } else {
      localStorage.setItem(STORAGE_KEY, id);
    }
    renderMeta();
  }

  function storedCredentialId() {
    return localStorage.getItem(STORAGE_KEY);
  }

  function renderMeta() {
    metaOrigin.textContent = origin;
    metaRp.textContent = rpId;
    metaCredential.textContent = storedCredentialId() || "(ninguna)";
  }

  /* ------------------------------------------------------------------ *
   * Diagnostico automatico
   * ------------------------------------------------------------------ */

  let diagnosticSettled = false;
  let diagnosticTimer = null;

  function fixedBytes(seed) {
    const bytes = new Uint8Array(32);
    for (let index = 0; index < bytes.length; index += 1) {
      bytes[index] = (seed + index) & 0xff;
    }
    return bytes;
  }

  function describeHook() {
    try {
      const credentials = navigator.credentials;
      if (!credentials || typeof credentials.create !== "function") {
        return { variant: "err", text: "hook: no disponible" };
      }
      const source = Function.prototype.toString.call(credentials.create);
      if (source.indexOf("[native code]") !== -1) {
        return { variant: "warn", text: "hook: nativo (sin puente)" };
      }
      if (
        source.indexOf("buildCreateRequest") !== -1 ||
        source.indexOf("immurok") !== -1 ||
        OUR_HOOK_PATTERN.test(source)
      ) {
        return { variant: "ok", text: "hook: immurok" };
      }
      const preview = source.replace(/\s+/g, " ").trim().slice(0, 60);
      return { variant: "err", text: "hook: otro (p. ej. Bitwarden) — " + preview };
    } catch (error) {
      return { variant: "err", text: "hook: no disponible (" + describeError(error) + ")" };
    }
  }

  function reportHookStatus() {
    const status = describeHook();
    appendLine(status.text, status.variant);
  }

  function settleDiagnostic(variant, text) {
    if (diagnosticSettled) {
      return;
    }
    diagnosticSettled = true;
    if (diagnosticTimer !== null) {
      clearTimeout(diagnosticTimer);
      diagnosticTimer = null;
    }
    appendLine(text, variant);
  }

  function runDiagnostic() {
    try {
      if (diagnosticSettled) {
        return;
      }
      diagnosticTimer = setTimeout(() => {
        settleDiagnostic("err", "diagnostico: sin respuesta del content script en 3 s");
      }, DIAG_TIMEOUT_MS);
      window.postMessage(
        {
          source: "immurok-page",
          payload: {
            id: DIAG_ID,
            action: "get",
            origin: origin,
            rpId: rpId,
            challenge: bytesToBase64Url(fixedBytes(0)),
            allowCredentials: [{ type: "public-key", id: bytesToBase64Url(fixedBytes(64)) }]
          }
        },
        origin
      );
    } catch (error) {
      settleDiagnostic(
        "err",
        "diagnostico: no se pudo sondear el content script (" + describeError(error) + ")"
      );
    }
  }

  function handleDiagnosticResponse(payload) {
    if (!payload || payload.id !== DIAG_ID) {
      return false;
    }
    if (diagnosticSettled) {
      return true;
    }
    if (payload.ok === true) {
      settleDiagnostic("warn", "diagnostico: content script OK, host responde OK (inesperado)");
      return true;
    }
    const error = payload.error && typeof payload.error === "object" ? payload.error : null;
    const code = error && typeof error.code === "string" ? error.code : "desconocido";
    if (code === "NOT_ALLOWED") {
      settleDiagnostic("ok", "diagnostico: content script OK, host responde NOT_ALLOWED");
    } else {
      let text = "diagnostico: content script OK, host responde " + code;
      if (error && typeof error.message === "string" && error.message) {
        text += " (" + error.message + ")";
      }
      settleDiagnostic("warn", text);
    }
    return true;
  }

  function setBusy(busy) {
    registerButton.disabled = busy;
    authenticateButton.disabled = busy;
    forgetButton.disabled = busy;
    clearButton.disabled = busy;
  }

  function describeClientData(clientDataJSON) {
    if (!clientDataJSON) {
      return;
    }
    try {
      const text = new TextDecoder().decode(clientDataJSON);
      const parsed = JSON.parse(text);
      appendLine(
        "  clientDataJSON: type=" +
          parsed.type +
          " origin=" +
          parsed.origin +
          " challenge=" +
          String(parsed.challenge).slice(0, 16) +
          "...",
        "muted"
      );
      return parsed;
    } catch (error) {
      appendLine("  clientDataJSON ilegible: " + describeError(error), "err");
      return null;
    }
  }

  function summarizeCredential(credential, expectedChallenge) {
    if (!credential) {
      return;
    }
    appendLine(
      "  id=" + credential.id + " rawId=" + credential.rawId.byteLength + " B",
      "muted"
    );
    appendLine(
      "  type=" +
        credential.type +
        " attachment=" +
        credential.authenticatorAttachment +
        " instanceof PublicKeyCredential=" +
        (typeof PublicKeyCredential === "function" && credential instanceof PublicKeyCredential),
      "muted"
    );
    const response = credential.response;
    if (response && response.clientDataJSON) {
      const parsed = describeClientData(response.clientDataJSON);
      if (parsed && expectedChallenge) {
        const matches = parsed.challenge === expectedChallenge;
        appendLine(
          "  challenge " + (matches ? "coincide" : "NO coincide") + " con el enviado",
          matches ? "ok" : "err"
        );
      }
    }
    if (response && typeof response.getTransports === "function") {
      appendLine("  getTransports()=" + JSON.stringify(response.getTransports()), "muted");
    }
    if (response && typeof response.getPublicKey === "function") {
      const publicKey = response.getPublicKey();
      appendLine(
        "  getPublicKey()=" +
          (publicKey ? publicKey.byteLength + " B" : "null") +
          " alg=" +
          response.getPublicKeyAlgorithm(),
        "muted"
      );
    }
    if (response && "userHandle" in response) {
      appendLine(
        "  userHandle=" + (response.userHandle ? response.userHandle.byteLength + " B" : "null"),
        "muted"
      );
    }
    try {
      appendRaw(credential.toJSON());
    } catch (error) {
      appendLine("  toJSON() fallo: " + describeError(error), "err");
    }
  }

  /* ------------------------------------------------------------------ *
   * Flujos
   * ------------------------------------------------------------------ */

  async function register() {
    setBusy(true);
    appendLine("== create ==");
    const since = bridgeEvents.length;
    const challenge = randomChallenge();
    const challengeB64 = bytesToBase64Url(challenge);

    const excludeCredentials = [];
    const storedId = storedCredentialId();
    if (excludeCheckbox.checked && storedId) {
      excludeCredentials.push({ type: "public-key", id: base64UrlToBytes(storedId) });
      appendLine("  excludeCredentials incluye la credencial guardada", "warn");
    }

    // Modo residente: pide una credencial descubrible para poder probar el
    // flujo usernameless. Sin marcar, se mantiene el comportamiento clasico.
    const resident = residentCheckbox.checked;
    const authenticatorSelection = resident
      ? { userVerification: "preferred", residentKey: "required", requireResidentKey: true }
      : { userVerification: "preferred", residentKey: "discouraged" };
    appendLine(
      resident
        ? "  modo residente: residentKey=required (credencial descubrible)"
        : "  modo por defecto: residentKey=discouraged",
      "muted"
    );

    try {
      const credential = await navigator.credentials.create({
        publicKey: {
          challenge,
          rp: { id: rpId, name: RP_NAME },
          user: { id: userId, name: USER_NAME, displayName: USER_DISPLAY_NAME },
          pubKeyCredParams: [
            { type: "public-key", alg: -7 },
            { type: "public-key", alg: -257 }
          ],
          authenticatorSelection,
          attestation: "none",
          timeout: TIMEOUT_MS,
          excludeCredentials
        }
      });
      await nextTask();
      const summary = reportBridge(since);
      appendLine("  OK: credencial creada", "ok");
      summarizeCredential(credential, challengeB64);
      const id = bytesToBase64Url(credential.rawId);
      storeCredentialId(id);
      if (summary.kind !== "bridge") {
        appendLine("  aviso: la credencial no vino del puente", "warn");
      }
    } catch (error) {
      await nextTask();
      reportBridge(since);
      appendLine("  ERROR: " + describeError(error), "err");
    } finally {
      setBusy(false);
    }
  }

  async function authenticate() {
    setBusy(true);
    appendLine("== get ==");
    const since = bridgeEvents.length;
    const challenge = randomChallenge();
    const challengeB64 = bytesToBase64Url(challenge);

    const allowCredentials = [];
    const storedId = storedCredentialId();
    if (residentCheckbox.checked) {
      appendLine("  flujo usernameless (allowCredentials vacio)", "warn");
    } else if (storedId) {
      allowCredentials.push({ type: "public-key", id: base64UrlToBytes(storedId) });
    } else {
      appendLine("  sin credencial guardada: allowCredentials vacio (usernameless)", "warn");
    }

    try {
      const credential = await navigator.credentials.get({
        publicKey: {
          challenge,
          rpId,
          allowCredentials,
          userVerification: "preferred",
          timeout: TIMEOUT_MS
        }
      });
      await nextTask();
      reportBridge(since);
      appendLine("  OK: asercion recibida", "ok");
      summarizeCredential(credential, challengeB64);
      storeCredentialId(bytesToBase64Url(credential.rawId));
    } catch (error) {
      await nextTask();
      reportBridge(since);
      appendLine("  ERROR: " + describeError(error), "err");
    } finally {
      setBusy(false);
    }
  }

  /* ------------------------------------------------------------------ *
   * Arranque
   * ------------------------------------------------------------------ */

  window.addEventListener(
    "message",
    (event) => {
      if (event.source !== window) {
        return;
      }
      if (event.origin !== origin) {
        return;
      }
      const data = event.data;
      if (!data || typeof data !== "object" || data.source !== "immurok-ext") {
        return;
      }
      if (handleDiagnosticResponse(data.payload)) {
        return;
      }
      bridgeEvents.push(data.payload);
    },
    false
  );

  registerButton.addEventListener("click", register);
  authenticateButton.addEventListener("click", authenticate);
  forgetButton.addEventListener("click", () => {
    localStorage.removeItem(STORAGE_KEY);
    renderMeta();
    appendLine("credencial guardada olvidada", "muted");
  });
  clearButton.addEventListener("click", () => {
    logElement.textContent = "";
    appendLine("log limpiado", "muted");
  });

  reportHookStatus();
  renderMeta();
  if (rpId === "[::1]") {
    appendLine(
      "aviso: Chrome no admite IPv6 entre corchetes en los match patterns; usa http://localhost o http://127.0.0.1",
      "warn"
    );
  } else if (rpId !== "localhost" && rpId !== "127.0.0.1") {
    appendLine(
      "aviso: sirve la pagina desde http://localhost o http://127.0.0.1 (rp.id actual: " +
        rpId +
        ")",
      "warn"
    );
  }
  if (!window.isSecureContext) {
    appendLine("aviso: WebAuthn requiere contexto seguro (https o localhost)", "warn");
  }
  appendLine("harness listo — pulsa Registrar para empezar", "muted");
  setTimeout(runDiagnostic, 100);
})();
