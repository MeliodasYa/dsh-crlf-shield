import assert from "node:assert/strict";
import test from "node:test";
import { apply as applyPlugin } from "../index.mjs";
import { generate } from "../server/generator.mjs";
import { scanText } from "../server/scanner.mjs";

test("Catches CRLF headers, SMTP header injection, Host reset poisoning, log forging & raw CRLF concat", () => {
  const dirty = `
export async function handler(req, res) {
  res.setHeader("X-Filename", req.query.name);
  const resetUrl = \`https://\${req.headers.host}/reset?tok=1\`;
  console.info(\`login user=\${req.query.user}\`);
  const raw = "Subject: Hi\\r\\nTo: " + req.body.to;
  await sendMail({ to: "a@example.com", subject: req.body.sub, text: resetUrl + raw });
}
`;
  const rules = new Set(scanText(dirty, "src/headers.ts").map((f) => f.ruleId));
  for (const r of [
    "HTTP_HEADER_CRLF_INJECTION",
    "HOST_HEADER_RESET_LINK_POISONING",
    "LOG_FORGING_UNESCAPED_NEWLINES",
    "RAW_HEADER_NEWLINE_CONCAT",
    "SMTP_MAIL_HEADER_INJECTION",
  ]) {
    assert.ok(rules.has(r), r);
  }
});

test("Generates CRLF, mail, log & pinned URL guards cleanly", async () => {
  assert.equal(generate({ input: "publicOrigin=http://evil.example.com" }).ok, false);
  const res = generate({ input: "publicOrigin=https://app.example.com maxHeaderLen=512" });
  assert.equal(res.ok, true);
  assert.equal(scanText(res.code, "crlf-guards.mjs").length, 0);

  const mod = await import("data:text/javascript," + encodeURIComponent(res.code));
  assert.throws(() => mod.assertHeaderSafeValue("bad\r\nSet-Cookie: a=1", "X-Test"));
  assert.equal(mod.assertHeaderSafeValue("report.pdf", "X-Test"), "report.pdf");
  assert.equal(mod.sanitizeMailHeader("Hello\r\nBcc: spy@example.com"), "Hello Bcc: spy@example.com");
  assert.equal(mod.sanitizeLogLine("ok\n[ERROR] fake\x1b[31m"), "ok\\n[ERROR] fake");
  assert.equal(mod.buildPinnedPublicUrl("/reset", { token: "abc" }), "https://app.example.com/reset?token=abc");
  assert.throws(() => mod.buildPinnedPublicUrl("//attacker.example.com/reset"));
});

test("Cordis plugin registration enforces ownerAdmission 403/200", async () => {
  const routes = []; const tools = [];
  applyPlugin({
    inject(deps, fn) {
      if (deps.includes("tools")) fn({ tools: { register: (t) => tools.push(t) } });
      if (deps.includes("webServer")) fn({ connection: { admit: () => ({ peer: { principal: { kind: "owner" } } }) }, webServer: { register: (r) => routes.push(r) } });
    },
  });
  assert.equal(tools.length, 2);
  let status = 0;
  const res = { headersSent: false, writeHead(s) { status = s; }, end() {} };
  await routes[0].handler({ url: "/dsh-crlf-shield/api/state", method: "GET" }, res, { principal: { kind: "guest" } });
  assert.equal(status, 403);
  await routes[0].handler({ url: "/dsh-crlf-shield/api/state", method: "GET" }, res, { principal: { kind: "owner" } });
  assert.equal(status, 200);
});
