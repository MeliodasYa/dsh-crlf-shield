/**
 * Zero-dependency HTTP/SMTP CRLF sanitizer, log-line escaper & pinned public URL builder.
 */
function parseKv(input) {
  const out = {};
  for (const part of String(input || "").trim().split(/\s+/)) {
    const idx = part.indexOf("=");
    if (idx > 0) out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

export function generate({ input = "" } = {}) {
  const kv = parseKv(input);
  const rawOrigin = kv.publicOrigin || "";
  if (!rawOrigin) return { ok: false, error: "Provide 'publicOrigin=https://app.example.com maxHeaderLen=512'." };
  let originUrl;
  try { originUrl = new URL(rawOrigin); } catch { return { ok: false, error: "Invalid publicOrigin URL." }; }
  const isLocal = originUrl.protocol === "http:" && (originUrl.hostname === "localhost" || originUrl.hostname === "127.0.0.1");
  if (originUrl.protocol !== "https:" && !isLocal) return { ok: false, error: "publicOrigin must use https:// (or http://localhost)." };
  const maxHeaderLen = Number(kv.maxHeaderLen || 512);
  if (!Number.isFinite(maxHeaderLen) || maxHeaderLen < 32 || maxHeaderLen > 8192) {
    return { ok: false, error: "maxHeaderLen must be between 32 and 8192." };
  }

  const code = `export const PUBLIC_ORIGIN = ${JSON.stringify(originUrl.origin)};
export const MAX_HEADER_LEN = ${Math.round(maxHeaderLen)};

export function assertHeaderSafeValue(value, name = "header", maxLen = MAX_HEADER_LEN) {
  const str = String(value ?? "");
  if (str.length > maxLen) throw new RangeError(\`\${name} exceeds max length (\${maxLen}).\`);
  if (/[\\r\\n\\0\\u0000-\\u001f\\u007f]/.test(str)) throw new RangeError(\`\${name} contains forbidden CR/LF/control characters.\`);
  return str;
}

export function sanitizeMailHeader(value, maxLen = 250) {
  return String(value ?? "").replace(/[\\r\\n\\0\\u0000-\\u001f\\u007f]+/g, " ").trim().slice(0, maxLen);
}

export function sanitizeLogLine(value, maxLen = 1024) {
  return String(value ?? "")
    .replace(/\\x1b\\[[0-9;]*[a-zA-Z]/g, "")
    .replace(/\\r/g, "\\\\r")
    .replace(/\\n/g, "\\\\n")
    .replace(/\\u2028/g, "\\\\u2028")
    .replace(/\\u2029/g, "\\\\u2029")
    .slice(0, maxLen);
}

export function buildPinnedPublicUrl(pathname = "/", params = {}) {
  const cleanPath = String(pathname || "/").startsWith("/") ? String(pathname || "/") : "/" + String(pathname);
  const url = new URL(cleanPath, PUBLIC_ORIGIN);
  if (url.origin !== PUBLIC_ORIGIN) throw new Error("Cross-origin path escape rejected.");
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== null) url.searchParams.set(k, String(v));
  }
  return url.toString();
}
`;
  return { ok: true, publicOrigin: originUrl.origin, maxHeaderLen: Math.round(maxHeaderLen), code };
}
