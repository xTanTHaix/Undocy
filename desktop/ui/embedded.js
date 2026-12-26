// =============================================================================
// EMBEDDED HUB HOST — bridges mcp_app/dist/hub.html postMessage JSON-RPC 2.0
// to the loopback /api/mcp_tool and /api/open_link endpoints.
// Zero inline styles, zero inline scripts, zero innerHTML, strict same-origin.
// =============================================================================

const params = new URLSearchParams(window.location.search);
const token = params.get("t") || "";
const requestedLocale = params.get("lang") || navigator.language || "en";
const frame = document.getElementById("hub-frame");
const errorBox = document.getElementById("embedded-error");

function showError(message) {
  if (!errorBox) return;
  errorBox.textContent = message;
  errorBox.classList.remove("hidden");
}

function postReply(payload) {
  if (!frame || !frame.contentWindow) return;
  frame.contentWindow.postMessage(payload, window.location.origin);
}

function isAllowedExternalUrl(raw) {
  if (typeof raw !== "string" || !raw) return false;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

async function handleToolCall(msg) {
  const name = msg.params?.name;
  const args = msg.params?.arguments;
  if (typeof name !== "string" || !name.startsWith("undocy_app_")) {
    postReply({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        content: [{ type: "text", text: "tool_not_allowed" }],
        structuredContent: { ok: false, error: "tool_not_allowed" },
        isError: true,
      },
    });
    return;
  }

  try {
    const url = `/api/mcp_tool?t=${encodeURIComponent(token)}`;
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      credentials: "same-origin",
      cache: "no-store",
      body: JSON.stringify({
        name,
        arguments: args && typeof args === "object" && !Array.isArray(args) ? args : {},
      }),
    });
    const payload = await response.json();
    if (!response.ok || !payload?.ok || !payload?.result) {
      const errText = String(payload?.error || `http_${response.status}`);
      postReply({
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          content: [{ type: "text", text: errText }],
          structuredContent: { ok: false, error: errText },
          isError: true,
        },
      });
      return;
    }

    const res = payload.result;
    const replyResult = {
      content: Array.isArray(res.content) ? res.content : [],
      isError: Boolean(res.isError),
    };
    if (Object.prototype.hasOwnProperty.call(res, "structuredContent")) {
      replyResult.structuredContent = res.structuredContent;
    }
    postReply({ jsonrpc: "2.0", id: msg.id, result: replyResult });
  } catch (err) {
    const errText = String(err?.message || err || "bridge_error");
    postReply({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        content: [{ type: "text", text: errText }],
        structuredContent: { ok: false, error: errText },
        isError: true,
      },
    });
  }
}

async function handleOpenLink(msg) {
  const targetUrl = msg.params?.url;
  if (!isAllowedExternalUrl(targetUrl)) {
    postReply({ jsonrpc: "2.0", id: msg.id, result: { isError: true } });
    return;
  }
  try {
    const url = `/api/open_link?t=${encodeURIComponent(token)}`;
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      credentials: "same-origin",
      cache: "no-store",
      body: JSON.stringify({ url: targetUrl }),
    });
    const payload = await response.json();
    postReply({
      jsonrpc: "2.0",
      id: msg.id,
      result: payload?.ok ? {} : { isError: true },
    });
  } catch {
    postReply({ jsonrpc: "2.0", id: msg.id, result: { isError: true } });
  }
}

window.addEventListener("message", (event) => {
  if (!frame || event.source !== frame.contentWindow) return;
  if (event.origin !== window.location.origin) return;
  const msg = event.data;
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") return;

  if (msg.method === "ui/initialize" && msg.id != null) {
    postReply({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        protocolVersion: "2026-01-26",
        hostInfo: { name: "undocy-desktop-hub", version: "0.1.0" },
        hostCapabilities: { openLinks: {} },
        hostContext: { theme: "dark", locale: requestedLocale },
      },
    });
    return;
  }

  if (msg.method === "ui/notifications/initialized") {
    return;
  }

  if (msg.method === "tools/call" && msg.id != null) {
    void handleToolCall(msg);
    return;
  }

  if (msg.method === "ui/open-link" && msg.id != null) {
    void handleOpenLink(msg);
    return;
  }

  if (msg.method === "ui/message" && msg.id != null) {
    postReply({ jsonrpc: "2.0", id: msg.id, result: {} });
    return;
  }

  if (msg.id != null) {
    postReply({
      jsonrpc: "2.0",
      id: msg.id,
      error: { code: -32601, message: "unsupported_method" },
    });
  }
});

if (!token) {
  showError("Missing session token for Undocy Hub.");
} else if (!frame) {
  showError("Embedded hub frame element is missing.");
} else {
  frame.addEventListener("error", () => {
    showError("Failed to load embedded Undocy Hub bundle.");
  });
  frame.src = `/embedded-hub.html?t=${encodeURIComponent(token)}`;
}
