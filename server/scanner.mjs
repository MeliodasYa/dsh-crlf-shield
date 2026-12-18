/**
 * CRLF header, SMTP header, Host-header link poisoning & log-forging scanner (zero deps).
 */
import path from "node:path";

const EXTS = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".py"]);

export function isEligibleFile(filePath) {
  const norm = String(filePath || "").toLowerCase();
  if (norm.endsWith(".d.ts") || norm.endsWith(".min.js")) return false;
  return EXTS.has(path.extname(norm));
}

function codeLines(text, ext) {
  let src = String(text || "");
  if (ext !== ".py") src = src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  return src.split(/\r?\n/).map((line) => (ext === ".py" ? line.replace(/(^|\s)#.*$/, "$1") : line.replace(/(^|[^:"'`\\])\/\/.*$/, "$1")));
}

export function scanText(rawText, fileLabel = "src/headers.ts") {
  const ext = path.extname(String(fileLabel).toLowerCase());
  const rawLines = String(rawText || "").split(/\r?\n/);
  const lines = codeLines(rawText, ext);
  const findings = [];
  const push = (ruleId, severity, i, col, message, fixHint) => {
    findings.push({ ruleId, severity, file: fileLabel, line: i + 1, column: Math.max(1, col + 1), snippet: String(rawLines[i] || "").trim().slice(0, 140), message, fixHint });
  };
  const callSlice = (lineIdx, startCol, maxLines = 10) => {
    let depth = 0; let started = false; let out = "";
    const endLine = Math.min(lines.length, lineIdx + maxLines);
    for (let r = lineIdx; r < endLine; r += 1) {
      const chunk = r === lineIdx ? lines[r].slice(startCol) : "\n" + lines[r];
      for (let c = 0; c < chunk.length; c += 1) {
        const ch = chunk[c]; out += ch;
        if (ch === "(") { depth += 1; started = true; }
        else if (ch === ")") { depth -= 1; if (started && depth <= 0) return out; }
      }
    }
    return out;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const code = lines[i];
    if (!code.trim()) continue;

    // 1. HTTP_HEADER_CRLF_INJECTION
    const hdrM = /(?:res|response)\.(?:setHeader|append|set|header)\s*\(|response\.headers\s*\[[^\]]+\]\s*=/.exec(code);
    if (hdrM) {
      const call = code.includes("(") ? callSlice(i, hdrM.index, 4) : code;
      if (/\b(?:req|request)\.(?:query|params|body|headers|args)\b/.test(call) && !/\b(?:assertHeaderSafeValue|stripCrlf)\s*\(/.test(call)) {
        push("HTTP_HEADER_CRLF_INJECTION", "CRITICAL", i, hdrM.index,
          "Unsanitized request input reaches an HTTP response header; CR/LF bytes can split responses or inject headers.",
          "Reject control chars (`\\r`, `\\n`, `\\0`) via `assertHeaderSafeValue()` before writing response headers.");
      }
    }

    // 2. SMTP_MAIL_HEADER_INJECTION
    const mailM = /\b(?:sendMail|sendmail|EmailMessage)\s*\(/.exec(code);
    if (mailM) {
      const call = callSlice(i, mailM.index, 10);
      if (/(?:subject|replyTo|from|to|cc)\s*:\s*[^,\n}]*\b(?:req|request)\.(?:body|query|args)\b/.test(call) && !/\b(?:sanitizeMailHeader|stripCrlf)\s*\(/.test(call)) {
        push("SMTP_MAIL_HEADER_INJECTION", "CRITICAL", i, mailM.index,
          "User input passed into SMTP mail header fields (`subject`, `replyTo`, `to`, `cc`) without stripping newlines enables Bcc/header injection.",
          "Scrub `\\r`, `\\n`, and control characters with `sanitizeMailHeader()`.");
      }
    }

    // 3. HOST_HEADER_RESET_LINK_POISONING
    const hostM = /https?:\/\/[^`"'+\n]*(?:\$\{[^}]*(?:req\.headers\.host|req\.headers\[["']x-forwarded-host["']\]|req\.get\(["']host["']\)|request\.host|request\.headers\.get\(["']x-forwarded-host["']\))|["']\s*\+\s*(?:req\.headers\.host|request\.host|req\.get\(["']host["']\)))/.exec(code);
    if (hostM) {
      push("HOST_HEADER_RESET_LINK_POISONING", "CRITICAL", i, hostM.index,
        "Building absolute links from client-controlled `Host` / `X-Forwarded-Host` headers enables password-reset token hijacking.",
        "Anchor generated absolute URLs to a pinned server-configured `PUBLIC_ORIGIN` via `buildPinnedPublicUrl()`.");
    }

    // 4. LOG_FORGING_UNESCAPED_NEWLINES
    const logM = /\b(?:console|logger|log|logging)\.(?:info|warn|error|debug)\s*\(/.exec(code);
    if (logM) {
      const call = callSlice(i, logM.index, 3);
      if (/(?:`[^`]*\$\{|f["'][^"']*\{|\+)[^;\n]*\b(?:req|request)\.(?:query|params|body|headers)\b/.test(call) && !/\b(?:sanitizeLogLine|JSON\.stringify)\s*\(/.test(call)) {
        push("LOG_FORGING_UNESCAPED_NEWLINES", "MEDIUM", i, logM.index,
          "Interpolating raw request parameters into log lines allows forged multi-line entries and ANSI terminal escapes.",
          "Normalize untrusted values with `sanitizeLogLine()` or structured `JSON.stringify()` logging.");
      }
    }

    // 5. RAW_HEADER_NEWLINE_CONCAT
    const rawM = /\\r\\n(?:Subject|To|From|Cc|Bcc|Set-Cookie|Location):/.exec(code);
    if (rawM && /\b(?:req|request)\./.test(code)) {
      push("RAW_HEADER_NEWLINE_CONCAT", "HIGH", i, rawM.index,
        "Concatenating raw `\\r\\nHeader:` strings with request values creates a direct header-injection sink.",
        "Pass structured header objects through an API library and validate values with `assertHeaderSafeValue()`.");
    }
  }

  return findings;
}
