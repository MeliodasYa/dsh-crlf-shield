/**
 * dsh-crlf-shield — Browser UI (Apple HIG CRLF Shield Workbench, zero external deps).
 */
window.__ModuleLoader__.load({
  id: "dsh-crlf-shield",
  factory: (require) => {
    const React = require("react");
    const { useState, useEffect, useCallback } = React;
    const h = React.createElement;

    const PANEL_ID = "dsh-crlf-shield-panel";
    const SIDE_ID = "dsh-crlf-shield-side";
    const API_BASE = "/dsh-crlf-shield/api";
    const STYLE_ID = "dsh-crlf-shield-style";

    const I18N = {
      "en": {
        "filesScanned": "Files",
        "critical": "Critical",
        "liveAlerts": "Live Alerts",
        "scanning": "Auditing...",
        "title": "CRLF Shield",
        "subtitle": "HTTP Header Split · SMTP Header · Host Poisoning · Log Forging · Raw CRLF",
        "auditTab": "Header Sinks",
        "guardTab": "Sanitizer Gen",
        "hits": "Header Sinks",
        "scanBtn": "Audit CRLF & Host",
        "genBtn": "Generate Guards",
        "noScan": "Click Audit CRLF & Host to catch response splitting, reset-link poisoning, and forged logs.",
        "cleanMsg": "Headers, mail fields, public reset URLs, and log lines sanitize control characters."
      },
      "zh": {
        "filesScanned": "已扫文件",
        "critical": "高危",
        "liveAlerts": "写入告警",
        "scanning": "正在审计...",
        "title": "CRLF Shield 头拆分与 Host 盾",
        "subtitle": "HTTP 头注入 · SMTP 邮件头 · Host 链接投毒 · 日志换行伪造 · 原始 CRLF 拼接",
        "auditTab": "头注入隐患",
        "guardTab": "清洗守卫生成",
        "hits": "头注入隐患",
        "scanBtn": "审计 CRLF / Host",
        "genBtn": "生成安全守卫",
        "noScan": "点击「审计 CRLF / Host」，抓出响应拆分、邮件头夹带与伪造 Host 密码重置链接。",
        "cleanMsg": "未发现响应头注入、邮件头未过滤、Host 投毒或日志换行伪造漏洞！"
      }
    };

    const CSS = `
.cr-root { --cr-bg:#f5f5f7; --cr-surface:#ffffff; --cr-glass:rgba(255,255,255,0.78); --cr-fill:rgba(118,118,128,0.12); --cr-border:rgba(60,60,67,0.12); --cr-text:#1d1d1f; --cr-text-2:rgba(29,29,31,0.68); --cr-blue:#0071e3; --cr-green:#248a3d; --cr-red:#d70015; --cr-red-tint:rgba(255,59,48,0.14); --cr-font:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","PingFang SC",sans-serif; --cr-mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace; font-family:var(--cr-font); color:var(--cr-text); background:var(--cr-bg); height:100%; display:flex; flex-direction:column; overflow:hidden; -webkit-font-smoothing:antialiased; }
html.dark .cr-root,[data-theme="dark"] .cr-root,[data-color-mode="dark"] .cr-root { --cr-bg:#000000; --cr-surface:#1c1c1e; --cr-glass:rgba(28,28,30,0.78); --cr-fill:rgba(118,118,128,0.24); --cr-border:rgba(255,255,255,0.12); --cr-text:#f5f5f7; --cr-text-2:rgba(245,245,247,0.70); --cr-blue:#0a84ff; --cr-green:#30d158; --cr-red:#ff453a; --cr-red-tint:rgba(255,69,58,0.18); }
@media (prefers-color-scheme:dark) { .cr-root { --cr-bg:#000000; --cr-surface:#1c1c1e; --cr-glass:rgba(28,28,30,0.78); --cr-fill:rgba(118,118,128,0.24); --cr-border:rgba(255,255,255,0.12); --cr-text:#f5f5f7; --cr-text-2:rgba(245,245,247,0.70); --cr-blue:#0a84ff; --cr-green:#30d158; --cr-red:#ff453a; --cr-red-tint:rgba(255,69,58,0.18); } }
.cr-num { font-variant-numeric:tabular-nums; }
.cr-bar { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:12px 16px; background:var(--cr-glass); backdrop-filter:blur(20px) saturate(180%); border-bottom:1px solid var(--cr-border); flex-wrap:wrap; }
.cr-seg { display:inline-flex; padding:2px; gap:2px; background:var(--cr-fill); border-radius:10px; }
.cr-seg button { border:0; background:transparent; color:var(--cr-text-2); font-size:12px; font-weight:500; padding:4px 10px; border-radius:8px; cursor:pointer; }
.cr-seg button[aria-selected="true"] { background:var(--cr-surface); color:var(--cr-text); box-shadow:0 1px 3px rgba(0,0,0,0.12); }
.cr-btn { border:0; border-radius:9999px; font-size:12px; font-weight:500; padding:6px 13px; cursor:pointer; background:var(--cr-fill); color:var(--cr-text); }
.cr-btn-primary { background:var(--cr-blue); color:#fff; }
.cr-body { flex:1; overflow-y:auto; padding:14px 16px; display:flex; flex-direction:column; gap:12px; }
.cr-bento { display:grid; grid-template-columns:repeat(auto-fit,minmax(135px,1fr)); gap:10px; }
.cr-card { background:var(--cr-surface); border:1px solid var(--cr-border); border-radius:14px; padding:13px 15px; }
.cr-kpi-label { font-size:11px; color:var(--cr-text-2); font-weight:500; }
.cr-kpi-val { font-size:21px; font-weight:600; letter-spacing:-0.025em; margin-top:3px; }
.cr-pill { display:inline-flex; align-items:center; gap:6px; padding:3px 9px; border-radius:9999px; font-size:11px; font-weight:600; border:1px solid var(--cr-border); background:var(--cr-fill); cursor:pointer; }
.cr-badge { display:inline-flex; align-items:center; padding:2px 8px; border-radius:9999px; font-size:11px; font-weight:600; }
.cr-area { width:100%; min-height:110px; box-sizing:border-box; background:var(--cr-fill); border:1px solid transparent; border-radius:10px; padding:9px 11px; color:var(--cr-text); font-family:var(--cr-mono); font-size:12px; outline:none; resize:vertical; }
`;

    function ensureStyle() { if (typeof document !== "undefined" && !document.getElementById(STYLE_ID)) { const el = document.createElement("style"); el.id = STYLE_ID; el.textContent = CSS; document.head.appendChild(el); } }
    function GlyphIcon({ size = 18 }) {
      return h("svg", { width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.75, strokeLinecap: "round", strokeLinejoin: "round" },
        h("path", { d: "M4 7L20 7M4 12L14 12M18 10L18 16L14 16M16 14L14 16L16 18" })
      );
    }
    async function apiFetch(route, opts = {}) { const res = await fetch(`${API_BASE}${route}`, { headers: { "Content-Type": "application/json", ...(opts.headers || {}) }, ...opts }); return res.json(); }
    class ErrorBoundary extends React.Component {
      constructor(props) { super(props); this.state = { error: null }; }
      static getDerivedStateFromError(error) { return { error }; }
      render() { return this.state.error ? h("div", { className: "cr-root", style: { padding: 16 } }, String(this.state.error.message || this.state.error)) : this.props.children; }
    }

    function MainPanel({ defaultLang = "zh" }) {
      const [lang, setLang] = useState(defaultLang);
      const t = I18N[lang] || I18N.en;
      const [tab, setTab] = useState("audit");
      const [state, setState] = useState(null);
      const [scan, setScan] = useState(null);
      const [ifaceIn, setIfaceIn] = useState("publicOrigin=https://app.example.com maxHeaderLen=512");
      const [gRes, setGRes] = useState(null);
      const [busy, setBusy] = useState(false);

      useEffect(() => { ensureStyle(); }, []);
      const refresh = useCallback(async () => { try { const r = await apiFetch("/state"); if (r?.ok) { setState(r); if (r.lastScan) setScan(r.lastScan); } } catch {} }, []);
      useEffect(() => { refresh(); }, [refresh]);

      async function runScan() { setBusy(true); try { const r = await apiFetch("/scan", { method: "POST", body: JSON.stringify({}) }); if (r?.ok) setScan(r); } finally { setBusy(false); } }
      async function genGuard() { setBusy(true); try { setGRes(await apiFetch("/generate", { method: "POST", body: JSON.stringify({ input: ifaceIn }) })); } finally { setBusy(false); } }

      return h("div", { className: "cr-root" },
        h("div", { className: "cr-bar" },
          h("div", { style: { display: "flex", alignItems: "center", gap: 10 } }, h(GlyphIcon, { size: 19 }),
            h("div", null, h("div", { style: { fontSize: 14, fontWeight: 600, letterSpacing: "-0.02em" } }, t.title), h("div", { style: { fontSize: 11, color: "var(--cr-text-2)" } }, t.subtitle))
          ),
          h("div", { style: { display: "flex", alignItems: "center", gap: 8 } },
            h("div", { className: "cr-seg" },
              h("button", { "aria-selected": tab === "audit", onClick: () => setTab("audit") }, t.auditTab),
              h("button", { "aria-selected": tab === "guard", onClick: () => setTab("guard") }, t.guardTab)
            ),
            h("button", { className: "cr-btn", onClick: () => setLang(lang === "zh" ? "en" : "zh") }, lang === "zh" ? "EN" : "中文"),
            h("button", { className: "cr-btn cr-btn-primary", disabled: busy, onClick: runScan }, busy ? t.scanning : t.scanBtn)
          )
        ),
        h("div", { className: "cr-body" },
          h("div", { className: "cr-bento cr-num" },
            h("div", { className: "cr-card" }, h("div", { className: "cr-kpi-label" }, t.filesScanned), h("div", { className: "cr-kpi-val" }, scan?.filesScanned ?? 0)),
            h("div", { className: "cr-card" }, h("div", { className: "cr-kpi-label" }, t.hits), h("div", { className: "cr-kpi-val", style: { color: (scan?.totalFindings || 0) > 0 ? "var(--cr-red)" : "var(--cr-green)" } }, scan?.totalFindings ?? 0)),
            h("div", { className: "cr-card" }, h("div", { className: "cr-kpi-label" }, t.critical), h("div", { className: "cr-kpi-val", style: { color: (scan?.criticalCount || 0) > 0 ? "var(--cr-red)" : "var(--cr-text)" } }, scan?.criticalCount ?? 0)),
            h("div", { className: "cr-card" }, h("div", { className: "cr-kpi-label" }, t.liveAlerts), h("div", { className: "cr-kpi-val" }, state?.liveAlerts?.length ?? 0))
          ),
          tab === "audit" && (!scan ? h("div", { className: "cr-card", style: { color: "var(--cr-text-2)", fontSize: 13 } }, t.noScan)
            : scan.totalFindings === 0 ? h("div", { className: "cr-card", style: { color: "var(--cr-green)", fontSize: 13, fontWeight: 500 } }, t.cleanMsg)
            : h("div", { style: { display: "flex", flexDirection: "column", gap: 8 } },
                ...scan.findings.slice(0, 60).map((f, idx) => h("div", { key: idx, className: "cr-card" },
                  h("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center" } },
                    h("span", { style: { fontFamily: "var(--cr-mono)", fontWeight: 600, fontSize: 12.5 } }, `${f.file}:${f.line}:${f.column}`),
                    h("span", { className: "cr-badge", style: { background: "var(--cr-red-tint)", color: "var(--cr-red)" } }, `${f.severity} · ${f.ruleId}`)
                  ),
                  h("div", { style: { fontSize: 12, color: "var(--cr-text-2)", marginTop: 4 } }, f.message),
                  h("div", { style: { fontSize: 11.5, color: "var(--cr-green)", marginTop: 4 } }, f.fixHint)
                )))),
          tab === "guard" && h("div", { className: "cr-card", style: { display: "flex", flexDirection: "column", gap: 10 } },
            h("textarea", { className: "cr-area", value: ifaceIn, onChange: (e) => setIfaceIn(e.target.value) }),
            h("div", null, h("button", { className: "cr-btn cr-btn-primary", disabled: busy, onClick: genGuard }, t.genBtn)),
            gRes && h("pre", { style: { fontFamily: "var(--cr-mono)", fontSize: 11.5, background: "var(--cr-fill)", padding: "8px 10px", borderRadius: 10, margin: 0, overflowX: "auto" } }, gRes.code || JSON.stringify(gRes, null, 2))
          )
        )
      );
    }

    function HeaderPill({ onClick }) {
      const [scan, setScan] = useState(null);
      useEffect(() => { ensureStyle(); let a = true; const l = async () => { try { const r = await apiFetch("/state"); if (a && r?.ok) setScan(r.lastScan); } catch {} }; l(); const t = setInterval(l, 15000); return () => { a = false; clearInterval(t); }; }, []);
      const c = scan?.totalFindings ?? 0;
      return h("button", { className: "cr-pill cr-num", onClick, title: "Open CRLF Shield" },
        h("span", { style: { width: 7, height: 7, borderRadius: "50%", background: !scan ? "#8e8e93" : c > 0 ? "#ff3b30" : "#34c759", display: "inline-block" } }),
        h("span", null, scan ? `CRLF · ${c} sinks` : "CRLF · Ready")
      );
    }

    function apply(ctx) {
      const lang = String(ctx?.locale?.current || (typeof navigator !== "undefined" ? navigator.language : "zh")).toLowerCase().startsWith("zh") ? "zh" : "en";
      const wrap = () => () => h(ErrorBoundary, null, h(MainPanel, { defaultLang: lang }));
      try {
        ctx.slots?.inject?.("main", function* () { yield ctx.slots.register({ name: "main", key: PANEL_ID }, wrap()); });
        ctx.slots?.inject?.("sidebar.panellist", () => ctx.slots.register({ name: "sidebar.panellist", id: PANEL_ID, order: 93, label: () => "CRLF Shield" }, () => h(GlyphIcon, { size: 18 })));
      } catch {}
      try {
        ctx.effect?.(() => ctx.sidebarRightTabs?.register?.({
          id: SIDE_ID, kind: SIDE_ID, priority: "extension", title: () => "CRLF Shield",
          guide: [{ id: "crguide", order: 83, title: () => "CRLF Shield", description: () => "CRLF, Host Header & Log-Forging Auditor" }],
        }), "dsh-crlf-shield: side tab");
        ctx.slots?.inject?.("sidebar.right.pane.tab", () => ctx.slots.register({ name: "sidebar.right.pane.tab", key: SIDE_ID }, wrap()));
        ctx.slots?.inject?.("conversation.session.header.utilities", () => ctx.slots.register({ name: "conversation.session.header.utilities", id: "dsh-crlf-shield-hdr", order: 65 }, () =>
          h(HeaderPill, { onClick: () => ctx.sidebarRight?.open?.({ kind: SIDE_ID }) || ctx.layout?.openPanel?.(PANEL_ID) })
        ));
      } catch {}
    }

    return { apply, inject: ["slots", "locale", "sidebarRightTabs", "sidebarRight", "layout"] };
  },
});
