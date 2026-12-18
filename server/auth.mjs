/**
 * Owner authentication helper for DSH WebServer HTTP APIs.
 */

function admitSuppliedPeer(peer) {
  if (!peer || typeof peer !== "object") return { ok: false, status: 403 };
  if (peer.signal?.aborted) return { ok: false, status: 401 };
  if (peer.principal?.kind === "owner") return { ok: true };
  return { ok: false, status: 403 };
}

export function ownerAdmission(connection, req, peer) {
  try {
    if (peer !== undefined) return admitSuppliedPeer(peer);
    if (!connection || typeof connection.admit !== "function") return { ok: false, status: 403 };
    const admission = connection.admit(req);
    if (!admission || typeof admission !== "object") return { ok: false, status: 403 };
    if ("rejection" in admission) {
      const status = Number(admission.rejection);
      return {
        ok: false,
        status: Number.isInteger(status) && status >= 400 && status <= 599 ? status : 403,
      };
    }
    if (admission.peer?.signal?.aborted) return { ok: false, status: 401 };
    if (admission.peer?.principal?.kind === "owner") return { ok: true };
    return { ok: false, status: 403 };
  } catch (error) {
    return { ok: false, status: 403, error };
  }
}

export function sendJson(res, status, body) {
  try {
    if (res.headersSent) {
      res.end();
      return;
    }
    res.writeHead(status, {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    });
    res.end(JSON.stringify(body));
  } catch {
    /* ignore */
  }
}

export function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error("Payload too large"));
        req.destroy?.();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8").trim();
        resolve(raw ? JSON.parse(raw) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}
