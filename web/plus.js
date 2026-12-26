/* Pi-hole Plus for Pi-hole: Hebrew translation, modern UI and new tools (AI assistant, devices, health). */
(function () {
  "use strict";

  // ------------------------------------------------------------------ basics
  const store = {
    get(k, d) { try { const v = localStorage.getItem(k); return v === null ? d : v; } catch (e) { return d; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* private mode */ } },
  };
  const lang = store.get("pp_lang", "he");
  const HE = lang === "he";
  const T = (he, en) => (HE ? he : en);
  const body = document.body;
  const WEBHOME = (body && body.dataset.webhome) || "/admin/";
  const loggedIn = body && body.classList.contains("logged-in");
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const $ = (sel, root) => (root || document).querySelector(sel);
  const el = (html) => { const t = document.createElement("template"); t.innerHTML = html.trim(); return t.content.firstElementChild; };
  const csrf = () => { const m = document.querySelector('meta[name="csrf-token"]'); return m ? m.content : ""; };

  // Slow requests answer with a job number first (a waiting page would stall Pi-hole's web server), and are asked for again.
  async function api(ep, data) {
    let j = await apiOnce(ep, data);
    for (let wait = 150; j && j.pp_job; wait = Math.min(1000, wait * 1.5)) {
      await new Promise((r) => setTimeout(r, wait));
      j = await apiOnce("job", { id: j.pp_job });
    }
    return j;
  }
  const offline = (msg) => Object.assign(new Error(msg), { offline: true });
  async function apiOnce(ep, data, post) { // post: sent as a body (only the block page component accepts that)
    let url = WEBHOME + "plus/api?ep=" + ep + "&lang=" + (HE ? "he" : "en");
    if (data !== undefined && !post) url += "&m=p&d=" + encodeURIComponent(JSON.stringify(data));
    url += "&a=1&_=" + Date.now();
    let r;
    try { r = await fetch(url, { credentials: "same-origin", headers: { "X-CSRF-TOKEN": csrf() || "none" }, ...(post ? { method: "POST", body: JSON.stringify(data) } : {}) }); }
    catch (e) { throw offline(T("אין חיבור לשרת", "No connection to the server")); }
    if (r.redirected && /login/.test(r.url)) throw new Error(T("צריך להתחבר מחדש", "Please log in again"));
    const txt = await r.text();
    let j;
    try { j = JSON.parse(txt); } catch (e) { throw offline(T("תשובה לא תקינה מהשרת", "Invalid server reply")); }
    if (j && j.error === "service unavailable") throw offline(T("שירות Pi-hole Plus לא זמין", "Pi-hole Plus service unavailable"));
    if (j && j.error && !j.need_key) throw new Error(j.error);
    return j;
  }

  const fmtBytes = (b) => { if (!b && b !== 0) return "-"; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; } return b.toFixed(i > 1 ? 1 : 0) + " " + u[i]; };
  const fmtNum = (n) => (n == null ? "-" : Number(n).toLocaleString(HE ? "he-IL" : "en-US"));
  function ago(ts) {
    if (!ts) return T("אף פעם", "never");
    const s = Math.max(0, Date.now() / 1000 - ts);
    if (s < 90) return T("עכשיו", "just now");
    if (s < 3600) return T(`לפני ${Math.round(s / 60)} דק'`, `${Math.round(s / 60)} min ago`);
    if (s < 86400) return T(`לפני ${Math.round(s / 3600)} שע'`, `${Math.round(s / 3600)} h ago`);
    return T(`לפני ${Math.round(s / 86400)} ימים`, `${Math.round(s / 86400)} days ago`);
  }
  function dur(sec) {
    const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
    return d ? T(`${d} ימים, ${h} שע'`, `${d}d ${h}h`) : T(`${h} שע', ${m} דק'`, `${h}h ${m}m`);
  }
  // keep domains and IPs readable inside right-to-left sentences
  const isolate = (h) => h.replace(/(^|[\s(>א-ת-])((?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,}(?::\d+)?|\d{1,3}(?:\.\d{1,3}){3})(?=$|[\s),.?!:;<])/gi, '$1<bdi dir="ltr">$2</bdi>');
  const textHtml = (t) => "<p>" + isolate(esc(t)) + "</p>";
  function md(text) {
    let h = esc(text);
    h = h.replace(/```([\s\S]*?)```/g, (m, c) => "<pre>" + c.trim() + "</pre>");
    h = h.replace(/`([^`\n]+)`/g, "<code>$1</code>");
    h = h.replace(/\*\*([^*\n]+)\*\*/g, "<b>$1</b>");
    h = isolate(h);
    const lines = h.split("\n");
    let out = "", inList = false;
    for (const ln of lines) {
      const m = ln.match(/^\s*(?:[-*•]|\d+[.)])\s+(.*)$/);
      if (m) { if (!inList) { out += "<ul>"; inList = true; } out += "<li>" + m[1] + "</li>"; continue; }
      if (inList) { out += "</ul>"; inList = false; }
      out += ln.trim() ? "<p>" + ln + "</p>" : "";
    }
    if (inList) out += "</ul>";
    return out;
  }

  // ------------------------------------------------------------------ toasts & confirm
  function toast(msg, kind) {
    let box = $("#pp-toasts");
    if (!box) { box = el('<div id="pp-toasts" aria-live="polite"></div>'); document.body.appendChild(box); }
    const t = el(`<div class="pp-toast pp-toast-${kind || "info"}"></div>`);
    t.textContent = msg;
    box.appendChild(t);
    setTimeout(() => t.classList.add("pp-out"), 3800);
    setTimeout(() => t.remove(), 4300);
  }
  function confirmBox(title, text, okLabel, danger, info) {
    return new Promise((resolve) => {
      const o = el(`<div class="pp-overlay pp-confirm-overlay"><div class="pp-confirm" role="alertdialog" aria-modal="true">
        <h4>${esc(title)}</h4><p>${esc(text)}</p>
        <div class="pp-row-end">${info ? "" : `<button class="pp-btn pp-btn-ghost" data-v="0">${T("ביטול", "Cancel")}</button>`}
        <button class="pp-btn ${danger ? "pp-btn-danger" : "pp-btn-primary"}" data-v="1">${esc(okLabel || T("אישור", "OK"))}</button></div></div></div>`);
      const done = (v) => { o.remove(); document.removeEventListener("keydown", onKey, true); resolve(v); };
      const onKey = (e) => { if (e.key === "Escape") { e.stopPropagation(); done(false); } };
      o.addEventListener("click", (e) => { const b = e.target.closest("[data-v]"); if (b) done(b.dataset.v === "1"); else if (e.target === o) done(false); });
      document.addEventListener("keydown", onKey, true);
      document.body.appendChild(o);
      o.querySelector('[data-v="1"]').focus();
    });
  }

  // ------------------------------------------------------------------ panel (side sheet)
  let panelEl = null, lastFocus = null;
  function closePanel() {
    if (!panelEl) return;
    const p = panelEl; panelEl = null;
    p.classList.remove("pp-open");
    setTimeout(() => p.remove(), 250);
    if (p._onClose) p._onClose();
    if (lastFocus) lastFocus.focus();
  }
  function openPanel(id, title, icon, contentEl, opts) {
    if (panelEl) { panelEl.remove(); if (panelEl._onClose) panelEl._onClose(); panelEl = null; }
    lastFocus = document.activeElement;
    const p = el(`<div class="pp-overlay pp-sheet-overlay"><aside class="pp-sheet ${opts && opts.wide ? "pp-wide" : ""}" role="dialog" aria-modal="true" aria-label="${esc(title)}">
      <header class="pp-sheet-head"><span class="pp-sheet-icon"><i class="fa-solid ${icon}"></i></span><h3>${esc(title)}</h3>
      <button class="pp-icon-btn pp-close" aria-label="${T("סגור", "Close")}"><i class="fa-solid fa-xmark"></i></button></header>
      <div class="pp-sheet-body"></div></aside></div>`);
    p.querySelector(".pp-sheet-body").appendChild(contentEl);
    p.addEventListener("mousedown", (e) => { if (e.target === p) closePanel(); });
    p.querySelector(".pp-close").addEventListener("click", closePanel);
    document.body.appendChild(p);
    panelEl = p;
    p.dataset.panel = id;
    requestAnimationFrame(() => p.classList.add("pp-open"));
    const f = p.querySelector("input,textarea,button:not(.pp-close)");
    if (f) setTimeout(() => f.focus(), 120);
    return p;
  }
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && panelEl && !$(".pp-confirm-overlay")) closePanel(); });

  // ------------------------------------------------------------------ translation
  const DICT = window.PP_HE || {};
  const PATTERNS = window.PP_HE_PATTERNS || [];
  const SKIP = new Set(["SCRIPT", "STYLE", "CODE", "PRE", "TEXTAREA", "KBD", "SAMP", "NOSCRIPT"]);
  const ATTRS = ["placeholder", "title", "data-original-title", "aria-label"];
  function trString(v) {
    const t = v.trim();
    if (!t || !/[A-Za-z]/.test(t)) return null;
    const n = t.replace(/\s+/g, " ");
    let h = DICT[n];
    if (h === undefined && n.endsWith(":") && DICT[n.slice(0, -1)] !== undefined) h = DICT[n.slice(0, -1)] + ":";
    if (h === undefined) {
      for (const [re, rep] of PATTERNS) { if (re.test(n)) { h = n.replace(re, rep); break; } }
    }
    if (h === undefined || h === n) return null;
    const lead = v.match(/^\s*/)[0], trail = v.match(/\s*$/)[0];
    return lead + h + trail;
  }
  function trAttrs(e) {
    for (const a of ATTRS) {
      const v = e.getAttribute && e.getAttribute(a);
      if (v) { const h = trString(v); if (h) e.setAttribute(a, h); }
    }
    if (e.tagName === "INPUT" && (e.type === "button" || e.type === "submit") && e.value) { const h = trString(e.value); if (h) e.value = h; }
  }
  function skipEl(e) { return SKIP.has(e.tagName) || (e.classList && (e.classList.contains("pp-no-tr") || e.classList.contains("pp-sheet"))) || e.isContentEditable; }
  function translate(root) {
    if (!root) return;
    if (root.nodeType === 3) {
      if (root.parentElement && root.parentElement.closest(".pp-no-tr,.pp-sheet,script,style,code,pre,textarea")) return;
      const h = trString(root.nodeValue); if (h) root.nodeValue = h; return;
    }
    if (root.nodeType !== 1 || skipEl(root) || (root.closest && root.closest(".pp-no-tr,.pp-sheet"))) return;
    trAttrs(root);
    const tw = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
      acceptNode(n) {
        if (n.nodeType === 1) { if (skipEl(n)) return NodeFilter.FILTER_REJECT; trAttrs(n); return NodeFilter.FILTER_SKIP; }
        return NodeFilter.FILTER_ACCEPT;
      },
    });
    const list = [];
    let n;
    while ((n = tw.nextNode())) list.push(n);
    for (const t of list) { const h = trString(t.nodeValue); if (h) t.nodeValue = h; }
  }
  if (HE) {
    const pending = new Set();
    let timer = 0;
    const flush = () => { timer = 0; const items = [...pending]; pending.clear(); for (const n of items) if (n.isConnected) translate(n); };
    const mo = new MutationObserver((muts) => {
      for (const m of muts) {
        if (m.type === "childList") m.addedNodes.forEach((x) => pending.add(x));
        else pending.add(m.target);
      }
      if (!timer) timer = setTimeout(flush, 40);
    });
    translate(document.body);
    if (document.title) document.title = document.title.replace("Pi-hole", "Pi-hole Plus");
    mo.observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRS });
  }

  // ------------------------------------------------------------------ biometric login (passkeys)
  const b2u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const u2b = (s) => { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)); };
  const waSupported = () => !!(window.PublicKeyCredential && window.isSecureContext && navigator.credentials) && !/^[\d.]+$|^\[/.test(location.hostname);
  async function waHook(stage, data) {
    const url = WEBHOME + "login?ppwa=" + stage + "&lang=" + (HE ? "he" : "en") + "&d=" + encodeURIComponent(JSON.stringify(data)) + "&_=" + Date.now();
    const txt = await (await fetch(url, { credentials: "same-origin", cache: "no-store" })).text();
    const m = txt.match(/<!--PPWA-->([\s\S]*?)<!--\/PPWA-->/);
    if (!m) throw new Error(T("השרת לא ענה", "No answer from the server"));
    const j = JSON.parse(m[1]);
    if (j.error) throw new Error(j.error);
    return j;
  }
  async function clientDiag(page) {
    let uvpa = null;
    try { uvpa = window.PublicKeyCredential ? await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable() : false; } catch (e) { uvpa = "err"; }
    return { page, host: location.hostname, secure: window.isSecureContext, pk: !!window.PublicKeyCredential, uvpa, ua: navigator.userAgent };
  }
  const reachSecure = (host) => new Promise((res) => {
    const img = new Image(); const t = setTimeout(() => res(false), 2500);
    img.onload = () => { clearTimeout(t); res(true); }; img.onerror = () => { clearTimeout(t); res(false); };
    img.src = `https://${host}/admin/img/logo.svg?pp=${Date.now()}`;
  });
  // http:// is always "Not secure" in the browser. Move to https:// on the same address, only when this device trusts
  // the server's certificate (the logo loads without an error), so nobody lands on a certificate warning.
  async function upgradeHttps() {
    if (location.protocol !== "http:" || location.port) return false;
    let stay = /[?&]pp_stay=1/.test(location.search); // ?pp_stay=1 keeps http in this tab
    try { if (stay) sessionStorage.setItem("pp_stay", "1"); else stay = !!sessionStorage.getItem("pp_stay"); } catch (e) { /* ignore */ }
    if (stay || !(await reachSecure(location.hostname))) return false;
    location.replace("https:" + location.href.slice(5));
    return true;
  }
  // The fingerprint button sits right on the login screen, above the password
  async function initBioLogin() {
    const form = $("#loginform");
    if (!form) return;
    if (await upgradeHttps()) return;
    const diag = await clientDiag("login");
    let opts;
    try { opts = await waHook("begin", { rp: location.hostname, origin: location.origin, diag }); } catch (e) { return; }
    const qs = new URLSearchParams(location.search);
    const place = (node) => {
      const wrap = el(`<div class="pp-bio-login pp-no-tr"></div>`);
      wrap.appendChild(node);
      wrap.appendChild(el(`<div class="pp-or"><span>${T("או עם סיסמה", "or with password")}</span></div>`));
      form.insertBefore(wrap, form.firstChild);
      return wrap;
    };
    const fpBtn = (label, sub) => el(`<button type="button" class="pp-bio-btn"><i class="fa-solid fa-fingerprint"></i><span>${label}${sub ? `<small>${sub}</small>` : ""}</span></button>`);
    // 1. plain address (e.g. http://192.168.1.10): biometrics live on the secure name, which Pi-hole points to this server
    if (opts && opts.https_url && !opts.off) {
      const b = fpBtn(opts.has_keys ? T("כניסה עם טביעת אצבע / זיהוי פנים", "Sign in with fingerprint / Face ID")
                                    : T("הגדר כניסה עם טביעת אצבע", "Set up fingerprint login"),
                      opts.has_keys ? "" : T("פעם ראשונה: עובר לכתובת המאובטחת", "First time: moves to the secure address"));
      b.addEventListener("click", () => { location.href = opts.https_url + (opts.has_keys ? "?pp_bio=1" : "?pp_setup=1"); });
      const w = place(b);
      // does this device reach the secure name (Pi-hole DNS answers it with this server's home address, or
      // Tailscale)? Load the logo from there; only then jump straight to the fingerprint prompt
      if (await reachSecure(new URL(opts.https_url).hostname)) {
        if (opts.has_keys && !qs.get("pp_stay")) {
          const stay = el(`<a href="?pp_stay=1" class="pp-bio-stay">${T("עובר לטביעת אצבע… הישאר עם סיסמה", "Opening fingerprint… stay with password")}</a>`);
          w.insertBefore(stay, w.lastChild);
          const t = setTimeout(() => location.replace(opts.https_url + "?pp_bio=1"), 700);
          stay.addEventListener("click", (e) => { e.preventDefault(); clearTimeout(t); stay.remove(); });
        }
      } else {
        b.disabled = true;
        w.insertBefore(el(`<p class="pp-bio-note"><i class="fa-solid fa-circle-info"></i> ${T("המכשיר הזה לא משתמש ב-Pi-hole כשרת DNS, אז טביעת אצבע לא זמינה בו. בטלפון בבית היא עובדת.", "This device doesn't use Pi-hole as its DNS, so fingerprint login isn't available here. It works on phones at home.")}</p>`), w.lastChild);
      }
      return;
    }
    if (opts && opts.off) return; // fingerprint login is switched off in the settings
    // 2. secure address but this browser can't do passkeys (e.g. an in-app browser)
    if (!waSupported()) {
      if (window.isSecureContext && !/^[\d.]+$/.test(location.hostname)) {
        form.insertBefore(el(`<p class="pp-bio-note pp-no-tr"><i class="fa-solid fa-circle-info"></i> ${T("הדפדפן הזה לא תומך בכניסה עם טביעת אצבע. פתח את הכתובת ב-Chrome.", "This browser can't do fingerprint login. Open this address in Chrome.")}</p>`), form.firstChild);
      }
      return;
    }
    // 3. secure address, no fingerprint registered yet: log in once with the password, we ask right after
    if (!opts || !opts.publicKey) {
      const b = fpBtn(T("הגדר כניסה עם טביעת אצבע", "Set up fingerprint login"), T("היכנס פעם אחת עם הסיסמה, ומיד נבקש את טביעת האצבע", "Log in once with the password; we'll ask for your fingerprint right after"));
      const show = () => { try { sessionStorage.setItem("pp_bio_setup", "1"); } catch (e) { /* ignore */ } const pw = form.querySelector("input[type=password]"); if (pw) pw.focus(); b.classList.add("pp-armed"); };
      b.addEventListener("click", show);
      place(b);
      if (qs.get("pp_setup")) show();
      return;
    }
    // 4. secure address with a registered fingerprint: offer it right away
    const btn = fpBtn(T("כניסה עם טביעת אצבע / זיהוי פנים", "Sign in with fingerprint / Face ID"));
    place(btn);
    const go = async () => {
      btn.disabled = true;
      try {
        const o = await waHook("begin", { rp: location.hostname, origin: location.origin });
        const pk = o.publicKey;
        const cred = await navigator.credentials.get({ publicKey: { ...pk, challenge: u2b(pk.challenge), allowCredentials: pk.allowCredentials.map((c) => ({ ...c, id: u2b(c.id) })) } });
        const r = await waHook("finish", { id: b2u(cred.rawId), clientDataJSON: b2u(cred.response.clientDataJSON),
          authenticatorData: b2u(cred.response.authenticatorData), signature: b2u(cred.response.signature) });
        document.cookie = `sid=${r.sid}; path=/; SameSite=Strict; Secure`;
        location.href = WEBHOME;
      } catch (e) {
        btn.disabled = false;
        if (e.name === "NotAllowedError") { try { sessionStorage.setItem("pp_bio_cancelled", "1"); } catch (x) { /* ignore */ } }
        else toast(e.message, "err");
      }
    };
    btn.addEventListener("click", go);
    let cancelled = false;
    try { cancelled = !!sessionStorage.getItem("pp_bio_cancelled"); } catch (e) { /* ignore */ }
    if (!cancelled || qs.get("pp_bio")) setTimeout(go, 350); // pop the fingerprint prompt as soon as the login screen opens
  }
  if (!loggedIn) { initBioLogin(); return; } // login / error pages: translation + theme (+ biometric button)

  // ------------------------------------------------------------------ navigation additions
  const TOOLS = [
    { id: "ai", icon: "fa-wand-magic-sparkles", he: "עוזר AI", en: "AI assistant", open: openAI },
    { id: "check", icon: "fa-magnifying-glass-chart", he: "למה האתר חסום?", en: "Why is it blocked?", open: () => openCheck() },
    { id: "virustotal", icon: "fa-virus-slash", he: "בדיקת VirusTotal", en: "VirusTotal check", open: () => openVirusTotal() },
    { id: "devices", icon: "fa-mobile-screen-button", he: "מכשירים בבית", en: "Home devices", open: openDevices },
    { id: "filters", icon: "fa-shield-halved", he: "בדיקת חסימה", en: "Blocking check", open: openFilters },
    { id: "sites", icon: "fa-handshake", he: "אתרים עם פרסומות", en: "Sites with ads", open: () => openSites() },
    { id: "youtube", icon: "fa-tv", he: "יוטיוב בלי פרסומות", en: "YouTube without ads", open: openYouTube },
    { id: "certs", icon: "fa-certificate", he: "תעודות ומסך חסימה", en: "Certificates & block page", open: openCerts },
    { id: "health", icon: "fa-heart-pulse", he: "בריאות השרת", en: "Server health", open: openHealth },
    { id: "attack", icon: "fa-crosshairs", he: "מצב תקיפה", en: "Attack mode", open: openAttack },
    { id: "settings", icon: "fa-sliders", he: "הגדרות Pi-hole Plus", en: "Pi-hole Plus settings", open: openSettings },
  ];
  function injectSidebar() {
    const menu = $(".sidebar-menu");
    if (!menu || $("#pp-menu")) return;
    const items = [el(`<li class="header text-uppercase pp-menu-header pp-no-tr" id="pp-menu">${T("Pi-hole Plus", "Pi-hole Plus")} <span class="pp-chip">AI</span></li>`)];
    for (const t of TOOLS) {
      const li = el(`<li class="pp-menu-item pp-no-tr"><a href="#" data-pp="${t.id}"><i class="fa-solid fa-fw menu-icon ${t.icon}"></i> <span>${T(t.he, t.en)}</span></a></li>`);
      li.querySelector("a").addEventListener("click", (e) => { e.preventDefault(); t.open(); if (window.innerWidth < 768) body.classList.remove("sidebar-open"); });
      items.push(li);
    }
    const first = menu.children[1] || null; // after the "Main" header + dashboard
    const dash = [...menu.children].find((li) => li.classList.contains("menu-main"));
    const anchor = dash ? dash.nextElementSibling : first;
    for (const it of items) menu.insertBefore(it, anchor);
  }
  function injectNavbar() {
    const nav = $(".navbar-custom-menu > .nav");
    if (!nav || $("#pp-nav")) return;
    const li = el(`<li id="pp-nav" class="pp-no-tr"><div class="pp-nav-actions">
      <button class="pp-icon-btn pp-hide-xs" data-act="palette" title="${T("חיפוש מהיר (Ctrl+K)", "Quick search (Ctrl+K)")}"><i class="fa-solid fa-magnifying-glass"></i></button>
      <button class="pp-icon-btn pp-bell" data-act="bell" title="${T("התראות", "Notifications")}"><i class="fa-solid fa-bell"></i><span class="pp-dotcount" hidden></span></button>
      <button class="pp-icon-btn" data-act="power" title="${T("הפעלה מחדש וכיבוי", "Restart & power")}"><i class="fa-solid fa-power-off"></i></button>
      <button class="pp-icon-btn" data-act="ai" title="${T("עוזר AI", "AI assistant")}"><i class="fa-solid fa-wand-magic-sparkles"></i></button>
      <button class="pp-icon-btn" data-act="theme" title="${T("מצב בהיר / כהה", "Light / dark")}"><i class="fa-solid ${store.get("pp_theme", "dark") === "dark" ? "fa-sun" : "fa-moon"}"></i></button>
      <button class="pp-icon-btn pp-lang-btn" data-act="lang" title="${T("English", "עברית")}">${T("EN", "עב")}</button>
    </div></li>`);
    li.addEventListener("click", (e) => {
      const b = e.target.closest("[data-act]");
      if (!b) return;
      if (b.dataset.act === "ai") openAI();
      if (b.dataset.act === "power") openPower(b);
      if (b.dataset.act === "bell") openBell(b);
      if (b.dataset.act === "palette") openPalette();
      if (b.dataset.act === "theme") toggleTheme();
      if (b.dataset.act === "lang") { store.set("pp_lang", HE ? "en" : "he"); location.reload(); }
    });
    nav.insertBefore(li, nav.firstChild);
  }
  function toggleTheme() {
    const cur = store.get("pp_theme", "dark"), next = cur === "dark" ? "light" : "dark";
    store.set("pp_theme", next);
    document.documentElement.classList.remove("pp-theme-" + cur);
    document.documentElement.classList.add("pp-theme-" + next);
    const i = $('#pp-nav [data-act="theme"] i');
    if (i) i.className = "fa-solid " + (next === "dark" ? "fa-sun" : "fa-moon");
  }
  // ---- small popup menu anchored to a button
  function openMenu(anchor, items, extraClass) {
    const old = $(".pp-menu-pop"); if (old) { old.remove(); if (old._anchor === anchor) return; }
    const m = el(`<div class="pp-menu-pop pp-no-tr ${extraClass || ""}" role="menu"></div>`);
    m._anchor = anchor;
    for (const it of items) {
      if (it.html) { m.appendChild(el(it.html)); continue; }
      const b = el(`<button role="menuitem" class="${it.danger ? "pp-danger" : ""}"><i class="fa-solid ${it.icon}"></i><span><b>${esc(it.label)}</b>${it.sub ? `<small>${esc(it.sub)}</small>` : ""}</span></button>`);
      b.addEventListener("click", () => { m.remove(); it.run(); });
      m.appendChild(b);
    }
    document.body.appendChild(m);
    const r = anchor.getBoundingClientRect();
    m.style.top = r.bottom + 8 + "px";
    const left = Math.min(Math.max(8, r.left + r.width / 2 - m.offsetWidth / 2), window.innerWidth - m.offsetWidth - 8);
    m.style.left = left + "px";
    const close = (e) => { if (!m.contains(e.target) && !anchor.contains(e.target)) { m.remove(); document.removeEventListener("mousedown", close, true); } };
    document.addEventListener("mousedown", close, true);
    const f = m.querySelector("button"); if (f) f.focus();
    return m;
  }
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") { const m = $(".pp-menu-pop"); if (m) m.remove(); } });

  // ---- power: restart DNS, update lists, reboot, shut down
  function powerItems() {
    const run = async (title, text, okLabel, action, danger, after) => {
      if (!(await confirmBox(title, text, okLabel, danger))) return;
      try { await api("action", { action }); if (after) after(); else toast(T("בוצע ✓", "Done ✓"), "ok"); } catch (e) { toast(e.message, "err"); }
    };
    return [
      { html: `<div class="pp-menu-info" data-pinfo><span class="pp-muted">${T("בודק מוכנות להפעלה מחדש…", "Checking reboot readiness…")}</span></div>` },
      { icon: "fa-rotate-right", label: T("הפעל מחדש את ה-DNS", "Restart DNS"), sub: T("האינטרנט נעצר לשנייה", "Internet pauses for a second"),
        run: () => run(T("להפעיל מחדש את ה-DNS?", "Restart DNS?"), T("שרת ה-DNS יופעל מחדש. האינטרנט ייעצר לשנייה-שתיים.", "The DNS server restarts; internet pauses for a second or two."), T("הפעל מחדש", "Restart"), "restart_dns") },
      { icon: "fa-list-check", label: T("עדכן רשימות חסימה", "Update blocklists"), sub: T("לוקח כדקה", "Takes about a minute"),
        run: () => run(T("לעדכן את רשימות החסימה?", "Update blocklists?"), T("ההורדה והבנייה לוקחות כדקה.", "Downloading and rebuilding takes about a minute."), T("עדכן", "Update"), "update_gravity") },
      { icon: "fa-stethoscope", label: T("בדוק ותקן עכשיו", "Check & fix now"), sub: T("אבחון ותיקון עצמי", "Diagnostics & self-repair"), run: () => openHealth() },
      { html: '<div class="pp-menu-sep"></div>' },
      { icon: "fa-arrows-rotate", label: T("הפעל מחדש את השרת", "Restart the server"), sub: T("כדקה בלי אינטרנט", "About a minute without internet"), danger: true,
        run: () => run(T("להפעיל מחדש את השרת?", "Restart the server?"), T("כל הבית יהיה בלי אינטרנט כדקה, עד שהשרת יעלה בחזרה.", "The whole house will be without internet for about a minute until the server is back."), T("הפעל מחדש", "Restart"), "reboot_server", true, () => waitForServer(T("השרת מופעל מחדש…", "The server is restarting…"))) },
      { icon: "fa-power-off", label: T("כבה את השרת", "Shut down the server"), sub: T("האינטרנט בבית ייפסק עד שתדליק אותו", "No internet at home until you turn it on"), danger: true,
        run: () => run(T("לכבות את השרת?", "Shut down the server?"), T("האינטרנט בבית ייפסק לגמרי עד שתדליק את השרת ידנית.", "Internet at home stops completely until you switch the server back on by hand."), T("כבה", "Shut down"), "shutdown_server", true, () => waitForServer(T("השרת כבה. אפשר לסגור את הדף.", "The server is shutting down. You can close this page."), true)) },
    ];
  }
  function openPower(anchor) {
    const m = openMenu(anchor, powerItems());
    const box = m && m.querySelector("[data-pinfo]");
    if (!box) return;
    api("maint").then((x) => {
      if (x.platform && !x.platform.power) { // Docker: the host machine isn't ours to restart
        m.querySelectorAll(".pp-danger").forEach((b) => b.remove());
        box.innerHTML = `<span><i class="fa-brands fa-docker"></i> ${T("Pi-hole רץ ב-Docker", "Pi-hole runs in Docker")}</span><small class="pp-muted">${T("את המחשב עצמו מפעילים מחדש מהמחשב המארח", "Restart the machine itself from the host")}</small>`;
        return;
      }
      const lines = [];
      if (x.busy) lines.push(`<b class="pp-warn-txt"><i class="fa-solid fa-hourglass-half"></i> ${T("עדכון מערכת רץ עכשיו – חכה שיסתיים לפני הפעלה מחדש", "A system update is running – wait before restarting")}</b>`);
      if (x.dpkg_broken) lines.push(`<b class="pp-warn-txt"><i class="fa-solid fa-triangle-exclamation"></i> ${T("יש חבילות במצב לא תקין – הרץ 'בדוק ותקן' לפני הפעלה מחדש", "Some packages are half-installed – run Check & fix first")}</b>`);
      if (x.reboot_required) lines.push(`<b><i class="fa-solid fa-circle-exclamation pp-accent-txt"></i> ${T("מומלץ להפעיל מחדש כדי להשלים עדכונים", "A restart is recommended to finish updates")}</b>${x.reboot_pkgs.length ? `<small dir="ltr">${esc(x.reboot_pkgs.slice(0, 4).join(", "))}${x.reboot_pkgs.length > 4 ? " +" + (x.reboot_pkgs.length - 4) : ""}</small>` : ""}`);
      if (x.updates) lines.push(`<span>${T(`${x.updates} עדכוני מערכת ממתינים (מסך "בריאות השרת")`, `${x.updates} system updates waiting (Server health)`)}</span>`);
      if (!lines.length) lines.push(`<span><i class="fa-solid fa-circle-check pp-ok"></i> ${T("הכל מעודכן, אין צורך בהפעלה מחדש", "Up to date, no restart needed")}</span>`);
      lines.push(`<small class="pp-muted">${T("פועל כבר", "Up for")} ${dur(x.uptime)}</small>`);
      box.innerHTML = lines.join("");
    }).catch(() => { box.remove(); });
  }
  function waitForServer(text, noReturn) {
    const o = el(`<div class="pp-overlay pp-open pp-wait"><div class="pp-confirm"><div class="pp-spinner"></div><h4>${esc(text)}</h4><p class="pp-muted" data-s></p></div></div>`);
    document.body.appendChild(o);
    if (noReturn) return;
    const t0 = Date.now();
    let wentDown = false;
    const tick = async () => {
      o.querySelector("[data-s]").textContent = T(`עברו ${Math.round((Date.now() - t0) / 1000)} שניות`, `${Math.round((Date.now() - t0) / 1000)} seconds`);
      try {
        const r = await fetch(WEBHOME + "img/logo.svg?_=" + Date.now(), { cache: "no-store" });
        if (r.ok && wentDown) { location.reload(); return; }
      } catch (e) { wentDown = true; }
      if (Date.now() - t0 > 20000) wentDown = true; // server may come back before we notice it went down
      setTimeout(tick, 3000);
    };
    setTimeout(tick, 5000);
  }

  // ---- notification bell: self-repairs, bedtime events, actions
  const seenKey = "pp_events_seen";
  let lastEvents = [];
  async function pollEvents(first) {
    try {
      const r = await api("events", undefined);
      lastEvents = r.events || [];
      const seen = +store.get(seenKey, "0");
      const fresh = lastEvents.filter((e) => e.t > seen);
      const badge = $("#pp-nav .pp-dotcount");
      if (badge) { badge.hidden = !fresh.length; badge.textContent = fresh.length > 9 ? "9+" : fresh.length; }
      if (!first) for (const e of fresh.filter((x) => x.t > Date.now() / 1000 - 70)) toast((e.ok ? "🔧 " : "⚠️ ") + e.msg, e.ok ? "ok" : "err");
    } catch (e) { /* ignore */ }
  }
  function openBell(anchor) {
    store.set(seenKey, String(Math.floor(Date.now() / 1000)));
    const badge = $("#pp-nav .pp-dotcount"); if (badge) badge.hidden = true;
    const icon = { repair: "fa-screwdriver-wrench", schedule: "fa-moon", power: "fa-power-off", action: "fa-bolt", internet: "fa-wifi", device: "fa-circle-plus", update: "fa-download", backup: "fa-box-archive", request: "fa-hand" };
    const items = lastEvents.length ? lastEvents.slice(0, 12).map((e) => ({ html: `<div class="pp-event"><i class="fa-solid ${icon[e.kind] || "fa-circle-info"} ${e.ok ? "" : "pp-err"}"></i><span>${esc(e.msg)}<small>${ago(e.t)}</small></span></div>` }))
      : [{ html: `<div class="pp-event pp-muted">${T("אין התראות עדיין. כאן יופיעו תיקונים אוטומטיים ואירועי זמן שינה.", "No notifications yet. Self-repairs and bedtime events show up here.")}</div>` }];
    openMenu(anchor, [{ html: `<div class="pp-menu-title">${T("התראות", "Notifications")}</div>` }, ...items], "pp-menu-wide");
  }

  // ---- command palette (Ctrl+K)
  function openPalette() {
    if ($(".pp-palette")) return;
    const pages = [
      ["fa-house", T("לוח בקרה", "Dashboard"), ""], ["fa-file-lines", T("יומן שאילתות", "Query log"), "queries"],
      ["fa-shield-halved", T("רשימות חסימה", "Blocklists"), "groups/lists"], ["fa-list", T("דומיינים", "Domains"), "groups/domains"],
      ["fa-laptop", T("מכשירים (Pi-hole)", "Clients (Pi-hole)"), "groups/clients"], ["fa-user-group", T("קבוצות", "Groups"), "groups"],
      ["fa-network-wired", T("רשת", "Network"), "network"], ["fa-gear", T("הגדרות", "Settings"), "settings/system"],
      ["fa-box-archive", T("גיבוי ושחזור", "Backup & restore"), "settings/teleporter"],
    ];
    const base = [
      ...TOOLS.map((t) => ({ icon: t.icon, label: T(t.he, t.en), kind: T("כלי", "Tool"), run: t.open })),
      ...pages.map(([icon, label, path]) => ({ icon, label, kind: T("דף", "Page"), run: () => { location.href = WEBHOME + path; } })),
      { icon: "fa-pause", label: T("השהה חסימה ל-5 דקות", "Pause blocking for 5 minutes"), kind: T("פעולה", "Action"), run: () => api("action", { action: "pause_blocking", minutes: 5 }).then(() => toast(T("החסימה מושהית", "Blocking paused"), "ok")) },
      { icon: "fa-play", label: T("הפעל חסימה", "Resume blocking"), kind: T("פעולה", "Action"), run: () => api("action", { action: "resume_blocking" }).then(() => toast(T("החסימה פעילה", "Blocking on"), "ok")) },
      { icon: "fa-power-off", label: T("הפעלה מחדש וכיבוי…", "Restart & power…"), kind: T("פעולה", "Action"), run: () => openPower($('#pp-nav [data-act="power"]')) },
      { icon: "fa-box-archive", label: T("גבה עכשיו", "Back up now"), kind: T("פעולה", "Action"), run: () => api("backup_now", {}).then(() => toast(T("הגיבוי נשמר ✓", "Backup saved ✓"), "ok")) },
      { icon: "fa-pause", label: T("השהה חסימה לשעה", "Pause blocking for 1 hour"), kind: T("פעולה", "Action"), run: () => api("action", { action: "pause_blocking", minutes: 60 }).then(() => toast(T("החסימה מושהית לשעה", "Blocking paused for an hour"), "ok")) },
      { icon: "fa-stethoscope", label: T("הרץ אבחון ותיקון", "Run diagnostics & repair"), kind: T("פעולה", "Action"), run: () => api("autofix_run", {}).then(() => { toast(T("האבחון הסתיים", "Diagnostics finished"), "ok"); openHealth(); }) },
      { icon: "fa-shield-halved", label: T("ציון אבטחה", "Security score"), kind: T("כלי", "Tool"), run: () => api("security").then(openSecurity) },
      { icon: "fa-circle-half-stroke", label: T("החלף מצב בהיר/כהה", "Toggle light/dark"), kind: T("תצוגה", "View"), run: toggleTheme },
      { icon: "fa-language", label: T("Switch to English", "עבור לעברית"), kind: T("תצוגה", "View"), run: () => { store.set("pp_lang", HE ? "en" : "he"); location.reload(); } },
    ];
    const o = el(`<div class="pp-overlay pp-open pp-palette-wrap"><div class="pp-palette" role="dialog" aria-label="${T("חיפוש מהיר", "Quick search")}">
      <div class="pp-palette-in"><i class="fa-solid fa-magnifying-glass"></i><input placeholder="${T("חפש כלי, דף או פעולה… או שאל את ה-AI", "Search tools, pages, actions… or ask the AI")}" aria-label="${T("חיפוש", "Search")}"><kbd>Esc</kbd></div>
      <div class="pp-palette-list" role="listbox"></div></div></div>`);
    document.body.appendChild(o);
    const inp = o.querySelector("input"), list = o.querySelector(".pp-palette-list");
    let items = [], sel = 0;
    const close = () => o.remove();
    const render = () => {
      const q = inp.value.trim();
      const ql = q.toLowerCase();
      items = base.filter((it) => !ql || it.label.toLowerCase().includes(ql) || it.kind.toLowerCase().includes(ql));
      if (q) {
        if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(q)) items.unshift({ icon: "fa-magnifying-glass-chart", label: T(`בדוק את ${q}`, `Check ${q}`), kind: T("אתר", "Site"), run: () => openCheck(q) });
        items.push({ icon: "fa-wand-magic-sparkles", label: T(`שאל את ה-AI: "${q}"`, `Ask the AI: "${q}"`), kind: "AI", run: () => askAI(q) });
      }
      sel = Math.min(sel, Math.max(0, items.length - 1));
      list.innerHTML = items.map((it, i) => `<button role="option" class="${i === sel ? "on" : ""}" data-i="${i}"><i class="fa-solid ${it.icon}"></i><span>${esc(it.label)}</span><small>${esc(it.kind)}</small></button>`).join("");
    };
    list.addEventListener("click", (e) => { const b = e.target.closest("[data-i]"); if (b) { close(); items[+b.dataset.i].run(); } });
    inp.addEventListener("input", () => { sel = 0; render(); });
    inp.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") { sel = Math.min(items.length - 1, sel + 1); render(); e.preventDefault(); }
      if (e.key === "ArrowUp") { sel = Math.max(0, sel - 1); render(); e.preventDefault(); }
      if (e.key === "Enter" && items[sel]) { close(); items[sel].run(); }
      if (e.key === "Escape") close();
    });
    o.addEventListener("mousedown", (e) => { if (e.target === o) close(); });
    render();
    inp.focus();
  }
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openPalette(); }
  });
  function askAI(q) {
    openAI();
    setTimeout(() => { const ta = $(".pp-chat textarea"); if (ta) { ta.value = q; ta.form.requestSubmit(); } }, 300);
  }

  function injectFab() {
    if ($("#pp-fab")) return;
    const b = el(`<button id="pp-fab" class="pp-no-tr" aria-label="${T("פתח עוזר AI", "Open AI assistant")}"><i class="fa-solid fa-wand-magic-sparkles"></i><span>${T("שאל את ה-AI", "Ask AI")}</span></button>`);
    b.addEventListener("click", openAI);
    document.body.appendChild(b);
  }

  // ------------------------------------------------------------------ dashboard hero
  function injectHero() {
    if (!body.classList.contains("page-index") && !/\/admin\/?(index)?$/.test(location.pathname)) return;
    const content = $(".content-wrapper > .content, section.content");
    if (!content || $("#pp-hero")) return;
    const hr = new Date().getHours();
    const greet = hr < 5 ? T("לילה טוב", "Good night") : hr < 12 ? T("בוקר טוב", "Good morning") : hr < 17 ? T("צהריים טובים", "Good afternoon") : hr < 21 ? T("ערב טוב", "Good evening") : T("לילה טוב", "Good night");
    const hero = el(`<div id="pp-hero" class="pp-no-tr">
      <div class="pp-hero-main">
        <div class="pp-hero-text"><h2>${greet} 👋</h2><p>${T("הרשת שלך מוגנת. כל הכלים במקום אחד:", "Your network is protected. Everything in one place:")}</p></div>
        <form class="pp-hero-search" autocomplete="off">
          <i class="fa-solid fa-magnifying-glass"></i>
          <input type="text" dir="ltr" placeholder="${T("איזה אתר לא עובד?", "Which site doesn't work?")}" aria-label="${T("בדיקת אתר", "Check a site")}">
          <button class="pp-btn pp-btn-primary" type="submit">${T("בדוק", "Check")}</button>
        </form>
        <div class="pp-quick">
          <button class="pp-chip-btn" data-q="pause5" title="${T("השהה חסימה ל-5 דקות", "Pause blocking for 5 minutes")}"><i class="fa-solid fa-pause"></i> <span class="pp-q-long">${T("השהה חסימה", "Pause")}</span> ${T("5 דק'", "5 min")}</button>
          <button class="pp-chip-btn" data-q="pause30" title="${T("השהה חסימה ל-30 דקות", "Pause blocking for 30 minutes")}"><i class="fa-solid fa-pause"></i> ${T("30 דק'", "30 min")}</button>
          <button class="pp-chip-btn" data-q="pause60" title="${T("השהה חסימה לשעה", "Pause blocking for 1 hour")}"><i class="fa-solid fa-pause"></i> ${T("שעה", "1 hour")}</button>
          <button class="pp-chip-btn" data-q="resume"><i class="fa-solid fa-play"></i> ${T("הפעל חסימה", "Resume")}</button>
          <button class="pp-chip-btn" data-q="devices"><i class="fa-solid fa-mobile-screen-button"></i> ${T("מכשירים", "Devices")}</button>
          <button class="pp-chip-btn" data-q="health"><i class="fa-solid fa-heart-pulse"></i> ${T("בריאות", "Health")}<span class="pp-q-long">${T(" השרת", "")}</span></button>
        </div>
      </div>
      <div class="pp-insight">
        <div class="pp-insight-head"><span><i class="fa-solid fa-wand-magic-sparkles"></i> ${T("תובנות AI להיום", "Today's AI insights")}</span>
          <button class="pp-icon-btn pp-insight-refresh" title="${T("רענן", "Refresh")}"><i class="fa-solid fa-rotate"></i></button></div>
        <div class="pp-insight-body"><div class="pp-skeleton"></div><div class="pp-skeleton"></div><div class="pp-skeleton short"></div></div>
      </div>
    </div>`);
    content.insertBefore(hero, content.firstChild);
    hero.querySelector("form").addEventListener("submit", (e) => { e.preventDefault(); const v = hero.querySelector("input").value.trim(); if (v) openCheck(v); });
    hero.querySelector(".pp-quick").addEventListener("click", async (e) => {
      const b = e.target.closest("[data-q]"); if (!b) return;
      const q = b.dataset.q;
      if (q === "devices") return openDevices();
      if (q === "health") return openHealth();
      try {
        if (q === "resume") { await api("action", { action: "resume_blocking" }); toast(T("החסימה הופעלה", "Blocking enabled"), "ok"); }
        else { const m = +q.replace("pause", ""); await api("action", { action: "pause_blocking", minutes: m }); toast(T(`החסימה מושהית ל-${m} דקות`, `Blocking paused for ${m} min`), "ok"); }
      } catch (err) { toast(err.message, "err"); }
    });
    const ib = hero.querySelector(".pp-insight-body");
    const loadInsight = async (force) => {
      ib.innerHTML = '<div class="pp-skeleton"></div><div class="pp-skeleton"></div><div class="pp-skeleton short"></div>';
      try {
        const r = await api(force ? "ai_insight_refresh" : "ai_insight", force ? {} : undefined);
        if (r.need_key) {
          ib.innerHTML = `<p class="pp-muted">${T("חבר את עוזר ה-AI (חינם) כדי לקבל כאן תובנות יומיות על הרשת.", "Connect the free AI assistant to get daily insights here.")}</p>
          <button class="pp-btn pp-btn-primary pp-btn-sm" data-setup>${T("חבר AI בחינם", "Connect AI for free")}</button>`;
          ib.querySelector("[data-setup]").addEventListener("click", openSettings);
        } else if (r.ask) {
          ib.innerHTML = `<p class="pp-muted">${T("לחיצה תשלח סיכום של היום (אתרים, שמות מכשירים ומספרים) לשירות AI ציבורי וחינמי. בלי לחיצה לא נשלח כלום.", "One click sends today's summary (sites, device names and numbers) to a free public AI service. Nothing is sent without it.")}</p>
          <button class="pp-btn pp-btn-primary pp-btn-sm" data-ask>${T("כתוב תובנות", "Write insights")}</button>`;
          ib.querySelector("[data-ask]").addEventListener("click", () => loadInsight(true));
        } else ib.innerHTML = md(r.text || "") + (r.at ? `<div class="pp-insight-foot">${T("נכתב", "Written")} ${ago(r.at)} · ${T("המספרים החיים בשורת המצב", "live numbers in the status bar")}</div>` : "");
      } catch (err) { ib.innerHTML = `<p class="pp-muted">${esc(err.message)}</p>`; }
    };
    hero.querySelector(".pp-insight-refresh").addEventListener("click", () => loadInsight(true));
    loadInsight(false);
    injectDiag(hero);
    injectRateLimit(hero);
    injectRequests(hero);
    offerPlusUpdate(hero);
    injectCards(content);
    injectWeekly(content);
    offerBiometric(hero);
  }

  // ---- register this device for Face ID / fingerprint login (shared by the dashboard card and settings)
  async function waRegister(name) {
    try {
      const o = (await api("wa_reg_begin", { rp: location.hostname, origin: location.origin })).publicKey;
      const cred = await navigator.credentials.create({ publicKey: { ...o, challenge: u2b(o.challenge), user: { ...o.user, id: u2b(o.user.id) },
        excludeCredentials: (o.excludeCredentials || []).map((x) => ({ ...x, id: u2b(x.id) })) } });
      await api("wa_reg_finish", { name: name || defaultDeviceName(), clientDataJSON: b2u(cred.response.clientDataJSON), attestationObject: b2u(cred.response.attestationObject) });
      try { localStorage.setItem("pp_bio_done_" + location.hostname, "1"); } catch (e) { /* ignore */ }
      toast(T("נוסף ✓ מעכשיו אפשר להיכנס עם זיהוי פנים / טביעת אצבע", "Added ✓ You can now log in with Face ID / fingerprint"), "ok");
      return true;
    } catch (err) {
      if (err.name === "NotAllowedError") toast(T("בוטל או שהזמן עבר. נסה שוב.", "Cancelled or timed out. Try again."), "err");
      else if (err.name === "InvalidStateError") toast(T("המכשיר הזה כבר רשום ✓", "This device is already registered ✓"), "ok");
      else toast(T("שגיאה: ", "Error: ") + (err.message || err.name || String(err)), "err");
      return false;
    }
  }
  // On the secure address, a device without a passkey gets a one-tap card on the dashboard
  async function offerBiometric(hero) {
    let wanted = false;
    try { wanted = !!sessionStorage.getItem("pp_bio_setup"); sessionStorage.removeItem("pp_bio_setup"); } catch (e) { /* ignore */ }
    api("client_diag", await clientDiag("dashboard")).catch(() => {});
    let st;
    try { st = await api("wa_status", { rp: location.hostname }); } catch (e) { return; }
    if (st.enabled === false) return; // fingerprint login is switched off in the settings
    try { if (!wanted && localStorage.getItem("pp_bio_skip_" + location.hostname)) return; } catch (e) { /* ignore */ }
    if (!waSupported() && window.isSecureContext && st.https && st.https.configured === location.hostname) {
      const card = el(`<div class="pp-bio-offer pp-no-tr"><i class="fa-solid fa-circle-info"></i><div><b>${T("הדפדפן הזה לא תומך בטביעת אצבע", "This browser can't do fingerprint login")}</b>
        <span class="pp-muted pp-small">${T("פתח את הכתובת הזו ב-Chrome (לא מתוך וואטסאפ / ג'ימייל) ונסה שוב.", "Open this address in Chrome (not inside WhatsApp / Gmail) and try again.")}</span></div></div>`);
      hero.parentNode.insertBefore(card, hero);
      return;
    }
    if (!waSupported()) {
      // plain address (e.g. http://192.168.1.10): send the user to the secure name, where the phone allows biometrics
      const sec = st.https && st.https.configured;
      if (!sec || sec === location.hostname || !st.available) return;
      const card = el(`<div class="pp-bio-offer pp-no-tr"><i class="fa-solid fa-fingerprint"></i>
        <div><b>${T("רוצה להיכנס עם טביעת אצבע / זיהוי פנים?", "Want to log in with fingerprint / Face ID?")}</b>
        <span class="pp-muted pp-small">${T("זה עובד רק בכתובת המאובטחת. לחץ \"המשך\", היכנס פעם אחת עם הסיסמה, ושם לחץ \"הוסף\".", "It only works on the secure address. Tap \"Continue\", log in once with your password, then tap \"Add\" there.")}</span></div>
        <div class="pp-row"><button class="pp-btn pp-btn-ghost pp-btn-sm" data-skip>${T("לא עכשיו", "Not now")}</button><a class="pp-btn pp-btn-primary pp-btn-sm" href="https://${esc(sec)}/admin/">${T("המשך", "Continue")}</a></div></div>`);
      hero.parentNode.insertBefore(card, hero);
      card.querySelector("[data-skip]").addEventListener("click", () => { try { localStorage.setItem("pp_bio_skip_" + location.hostname, "1"); } catch (e) { /* ignore */ } card.remove(); });
      return;
    }
    if (!st.available || st.keys.some((k) => k.rp === location.hostname && k.name === defaultDeviceName())) return;
    if (st.keys.length && localStorage.getItem("pp_bio_done_" + location.hostname)) return;
    const card = el(`<div class="pp-bio-offer pp-no-tr"><i class="fa-solid fa-fingerprint"></i>
      <div><b>${T("להיכנס בפעם הבאה עם טביעת אצבע / זיהוי פנים?", "Log in next time with fingerprint / Face ID?")}</b>
      <span class="pp-muted pp-small">${T("לחיצה אחת, והמכשיר הזה יתחבר בלי סיסמה.", "One tap, and this device logs in without a password.")}</span></div>
      <div class="pp-row"><button class="pp-btn pp-btn-ghost pp-btn-sm" data-skip>${T("לא עכשיו", "Not now")}</button><button class="pp-btn pp-btn-primary pp-btn-sm" data-go>${T("הוסף", "Add")}</button></div></div>`);
    hero.parentNode.insertBefore(card, hero);
    card.querySelector("[data-skip]").addEventListener("click", () => { try { localStorage.setItem("pp_bio_skip_" + location.hostname, "1"); } catch (e) { /* ignore */ } card.remove(); });
    card.querySelector("[data-go]").addEventListener("click", async (e) => {
      e.target.disabled = true;
      if (await waRegister(defaultDeviceName())) card.remove(); else e.target.disabled = false;
    });
  }

  // ------------------------------------------------------------------ live diagnostics bar
  function injectDiag(hero) {
    if ($("#pp-diag")) return;
    const bar = el(`<div id="pp-diag" class="pp-diagbar pp-no-tr" aria-label="${T("מצב חי", "Live status")}">
      <div class="pp-dchip" title="${T("כמה זמן לוקח ל-Pi-hole לענות עכשיו", "How fast Pi-hole answers right now")}"><i class="fa-solid fa-bolt"></i><span>${T("תגובת DNS", "DNS reply")}</span><b data-k="local">–</b></div>
      <div class="pp-dchip" title="${T("זמן תגובה ממוצע של ספקי ה-DNS ב-24 שעות", "Average upstream response, last 24h")}"><i class="fa-solid fa-cloud-arrow-up"></i><span>${T("ספקי DNS", "Upstreams")}</span><b data-k="avg">–</b><span class="pp-dots" data-k="ups"></span></div>
      <div class="pp-dchip" title="${T("זיכרון שתופס שרת ה-DNS (pihole-FTL)", "Memory used by the DNS server (pihole-FTL)")}"><i class="fa-solid fa-memory"></i><span>FTL</span><b data-k="ftl">–</b></div>
      <div class="pp-dchip" data-k="sysc"><i class="fa-solid fa-server"></i><span>${T("שרת", "Server")}</span><b data-k="sys" dir="ltr">–</b></div>
    </div>`);
    hero.after(bar);
    const set = (k, v) => { const e = bar.querySelector(`[data-k="${k}"]`); if (e) e.innerHTML = v; };
    const ms = (v) => (v == null ? "–" : `<span dir="ltr">${v < 10 ? v.toFixed(1) : Math.round(v)} ms</span>`);
    async function load() {
      if (document.hidden) return;
      try {
        const d = await api("diag");
        set("local", ms(d.local_ms));
        set("avg", ms(d.avg_ms));
        set("ups", d.upstreams.map((u) => {
          const ok = u.probe_ms != null;
          return `<i class="pp-dot ${ok ? (u.probe_ms > 150 ? "warn" : "on") : "bad"}" title="${esc(u.addr)}${u.name ? " (" + esc(u.name) + ")" : ""}: ${ok ? Math.round(u.probe_ms) + " ms" : T("לא עונה", "not answering")} · ${fmtNum(u.count)} ${T("שאילתות", "queries")}"></i>`;
        }).join(""));
        set("ftl", d.ftl.rss ? `<span dir="ltr">${fmtBytes(d.ftl.rss)}</span>` : "–");
        const sy = d.sys || {};
        set("sys", `CPU ${sy.cpu ?? "–"}% · RAM ${sy.ram ?? "–"}%${sy.temp != null ? ` · ${Math.round(sy.temp)}°C` : ""}`);
        const sc = bar.querySelector('[data-k="sysc"]');
        sc.classList.toggle("pp-warn", (sy.ram || 0) >= 85 || (sy.swap || 0) >= 80 || (sy.temp || 0) >= 80);
        sc.title = T(`Swap: ${sy.swap ?? 0}%`, `Swap: ${sy.swap ?? 0}%`);
        const down = d.upstreams.filter((u) => u.probe_ms == null).length;
        bar.classList.toggle("pp-diag-bad", d.local_ms == null || (d.upstreams.length && down === d.upstreams.length));
      } catch (e) { /* keep last values */ }
    }
    load();
    setInterval(load, 30000);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) load(); });
  }

  // ------------------------------------------------------------------ rate-limit alert with one-click actions
  // ---- requests to open a site, sent from the block page
  function injectRequests(hero) {
    const holder = el(`<div id="pp-req" class="pp-no-tr"></div>`);
    hero.parentNode.insertBefore(holder, hero);
    async function load() {
      let r;
      try { r = await api("unblock_requests"); } catch (e) { return; }
      const list = r.requests || [];
      if (!list.length) { holder.innerHTML = ""; return; }
      holder.innerHTML = `<div class="pp-req"><div class="pp-req-head"><i class="fa-solid fa-hand"></i><b>${T("בקשות לפתיחת אתר", "Requests to open a site")}</b><span class="pp-badge">${list.length}</span></div>
        <ul>${list.slice(0, 5).map((q) => `<li data-d="${esc(q.domain)}"><div class="pp-req-txt"><b dir="ltr">${esc(q.domain)}</b>
          <span class="pp-muted pp-small">${esc(q.name || q.ip || T("מכשיר", "a device"))} · ${ago(q.t)}${q.count > 1 ? ` · ${T("ביקש", "asked")} ×${q.count}` : ""}</span>
          ${q.note ? `<span class="pp-req-note" dir="auto">“${esc(q.note)}”</span>` : ""}</div>
          <div class="pp-row"><button class="pp-btn pp-btn-primary pp-btn-sm" data-q="60">${T("פתח לשעה", "Open 1 hour")}</button>
          <button class="pp-btn pp-btn-ghost pp-btn-sm" data-q="day">${T("עד מחר", "Until tomorrow")}</button>
          <button class="pp-btn pp-btn-ghost pp-btn-sm" data-q="why" title="${T("למה זה חסום?", "Why is it blocked?")}"><i class="fa-solid fa-magnifying-glass"></i></button>
          <button class="pp-btn pp-btn-ghost pp-btn-sm" data-q="vt" title="${T("בדוק ב-VirusTotal", "Check on VirusTotal")}" aria-label="${T("בדוק ב-VirusTotal", "Check on VirusTotal")}"><i class="fa-solid fa-virus-slash"></i></button>
          <button class="pp-icon-btn pp-btn-xs" data-q="no" title="${T("דחה", "Decline")}" aria-label="${T("דחה", "Decline")}"><i class="fa-solid fa-xmark"></i></button></div></li>`).join("")}</ul></div>`;
      holder.querySelectorAll("[data-q]").forEach((b) => b.addEventListener("click", async () => {
        const d = b.closest("li").dataset.d, m = b.dataset.q;
        if (m === "why") { openCheck(d); return; }
        if (m === "vt") { openVirusTotal(d); return; }
        b.disabled = true;
        try {
          if (m !== "no") {
            await api("temp_allow_add", { domain: d, minutes: m === "day" ? 24 * 60 : 60 });
            toast(m === "day" ? T(`${d} פתוח ל-24 שעות`, `${d} is open for 24 hours`) : T(`${d} פתוח לשעה`, `${d} is open for 1 hour`), "ok");
          }
          await api("unblock_request_done", { domain: d });
          load();
        } catch (e) { toast(e.message, "err"); b.disabled = false; }
      }));
    }
    load();
    setInterval(() => { if (!document.hidden) load(); }, 60000);
  }

  function injectRateLimit(hero) {
    const holder = el(`<div id="pp-rl" class="pp-no-tr"></div>`);
    hero.parentNode.insertBefore(holder, hero);
    const why = {
      ptr_sweep: T("המכשיר סורק את כל הכתובות ברשת (בדיקות PTR הפוכות). זו התנהגות רגילה של טלוויזיות חכמות שמחפשות מכשירים – לא וירוס.",
        "The device is scanning every address on the network (reverse PTR lookups). Smart TVs do this to find devices – it isn't malware."),
      blocked_retry: T("המכשיר מנסה שוב ושוב להגיע לאתר חסום. ההגבלה מגינה על השרת; אפשר להשאיר את האתר חסום.",
        "The device keeps retrying a blocked site. The limit protects the server; it's fine to keep the site blocked."),
      burst: T("פרץ חריג של בקשות DNS. אם זה חוזר, כדאי לבדוק את המכשיר.", "An unusual burst of DNS requests. If it repeats, check the device."),
    };
    const key = (c) => `pp_rl_dismiss_${c.ip}_${c.start}`;
    async function load() {
      if (document.hidden) return;
      let r;
      try { r = await api("ratelimit"); } catch (e) { return; }
      const list = r.clients.filter((c) => c.active || !store.get(key(c), "")).slice(0, 2);
      holder.innerHTML = list.map((c) => {
        // the domain worth acting on is the one doing the flooding; a network scan (PTR sweep) has none
        const topDom = c.pattern !== "ptr_sweep" && c.top[0] && !/\.arpa$/.test(c.top[0].domain) ? c.top[0] : {};
        const meta = [c.ip, c.mac, c.vendor].filter(Boolean).map(esc).join(" · ");
        const when = c.active ? T(`התחיל ${ago(c.start)}`, `started ${ago(c.start)}`) : `${ago(c.start)} · ${T("נמשך", "lasted")} ${Math.max(1, Math.round((c.end - c.start) / 60))} ${T("דק'", "min")}`;
        return `<div class="pp-rl ${c.active ? "pp-rl-on" : ""}" role="alert" data-ip="${esc(c.ip)}" data-start="${c.start}">
          <div class="pp-rl-head"><span class="pp-rl-icon"><i class="fa-solid fa-gauge-high"></i></span>
            <div class="pp-rl-title"><b>${c.active ? T("הגבלת קצב פעילה עכשיו", "Rate limiting active now") : T("הגבלת קצב הופעלה", "Rate limiting was triggered")}: ${esc(c.name)}</b>
              <span class="pp-muted pp-small pp-rl-meta" dir="ltr">${meta}</span><span class="pp-muted pp-small">${when}</span></div>
            <button class="pp-icon-btn pp-btn-xs" data-x aria-label="${T("הסתר", "Dismiss")}" title="${T("הסתר", "Dismiss")}"><i class="fa-solid fa-xmark"></i></button></div>
          <div class="pp-rl-nums"><div><b>${fmtNum(c.peak_rpm)}</b><small>${T("שיא בקשות לדקה", "peak requests/min")}</small></div>
            <div><b>${fmtNum(r.limit.count)}</b><small>${T(`המגבלה ל-${r.limit.interval} שנ'`, `limit per ${r.limit.interval}s`)}</small></div>
            <div><b>${fmtNum(c.dropped)}</b><small>${T("בקשות שנדחו", "requests dropped")}</small></div></div>
          <p class="pp-rl-why">${why[c.pattern] || why.burst}</p>
          ${c.top.length ? `<div class="pp-rl-top">${c.top.slice(0, 4).map((t) => `<span class="pp-cat-chip ${t.blocked ? "pp-chip-blk" : ""}" dir="ltr">${esc(t.domain)} <small>×${fmtNum(t.count)}</small></span>`).join("")}</div>` : ""}
          <div class="pp-rl-actions">
            <a class="pp-btn pp-btn-ghost pp-btn-sm" href="${WEBHOME}queries?client_ip=${encodeURIComponent(c.ip)}"><i class="fa-solid fa-list"></i> ${T("שאילתות המכשיר", "Inspect queries")}</a>
            ${topDom.domain ? (topDom.blocked
              ? `<button class="pp-btn pp-btn-ghost pp-btn-sm" data-allow="${esc(topDom.domain)}"><i class="fa-solid fa-clock"></i> ${T("פתח ל-10 דק'", "Allow 10 min")}</button>`
              : `<button class="pp-btn pp-btn-ghost pp-btn-sm" data-deny="${esc(topDom.domain)}"><i class="fa-solid fa-ban"></i> ${T("חסום", "Block")} <span dir="ltr">${esc(topDom.domain)}</span></button>`) : ""}
            ${r.relaxed ? `<button class="pp-btn pp-btn-ghost pp-btn-sm" data-restore><i class="fa-solid fa-rotate-left"></i> ${T(`החזר מגבלה (מורחבת עד ${new Date(r.relaxed.until * 1000).toLocaleTimeString(HE ? "he-IL" : "en-US", { hour: "2-digit", minute: "2-digit" })})`, `Restore limit (relaxed until ${new Date(r.relaxed.until * 1000).toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit" })})`)}</button>`
              : `<button class="pp-btn pp-btn-ghost pp-btn-sm" data-relax><i class="fa-solid fa-sliders"></i> ${T("הרחב מגבלה לשעה", "Relax limit for 1 hour")}</button>`}
          </div></div>`;
      }).join("");
    }
    holder.addEventListener("click", async (e) => {
      const card = e.target.closest(".pp-rl"); if (!card) return;
      const c = { ip: card.dataset.ip, start: card.dataset.start };
      const b = e.target.closest("button"); if (!b) return;
      try {
        if (b.hasAttribute("data-x")) { store.set(key(c), "1"); card.remove(); return; }
        if (b.dataset.deny) {
          if (!(await confirmBox(T("לחסום את האתר?", "Block this site?"), `${b.dataset.deny} ${T("ייחסם לכל המכשירים בבית.", "will be blocked for every device at home.")}`, T("חסום", "Block"), true))) return;
          await api("action", { action: "deny_domain", domain: b.dataset.deny }); toast(T("האתר נחסם", "Site blocked"), "ok");
        } else if (b.dataset.allow) {
          await api("temp_allow_add", { domain: b.dataset.allow, minutes: 10 }); toast(T("פתוח ל-10 דקות", "Allowed for 10 minutes"), "ok");
        } else if (b.hasAttribute("data-relax")) {
          if (!(await confirmBox(T("להרחיב את הגבלת הקצב?", "Relax the rate limit?"), T("לשעה הקרובה מכשיר יוכל לשלוח הרבה יותר בקשות לפני שייחסם. אחר כך המגבלה חוזרת לבד.", "For the next hour devices can send many more requests before being limited. The limit then returns by itself."), T("הרחב לשעה", "Relax for 1 hour")))) return;
          await api("action", { action: "ratelimit_relax", minutes: 60 }); toast(T("המגבלה הורחבה לשעה", "Limit relaxed for an hour"), "ok");
        } else if (b.hasAttribute("data-restore")) {
          await api("action", { action: "ratelimit_restore" }); toast(T("המגבלה חזרה לרגיל", "Limit restored"), "ok");
        } else return;
        load();
      } catch (err) { toast(err.message, "err"); }
    });
    load();
    setInterval(load, 60000);
  }

  // ------------------------------------------------------------------ dashboard cards: internet, security, live
  function sparkline(vals, w, h) {
    const v = vals.filter((x) => x != null);
    if (v.length < 2) return "";
    const max = Math.max(...v) * 1.15 || 1, step = w / (vals.length - 1);
    let d = "", started = false;
    vals.forEach((x, i) => {
      if (x == null) { started = false; return; }
      const px = (i * step).toFixed(1), py = (h - (x / max) * h).toFixed(1);
      d += (started ? "L" : "M") + px + " " + py + " "; started = true;
    });
    return `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" class="pp-spark" aria-hidden="true"><path d="${d}" /></svg>`;
  }
  function injectCards(content) {
    if ($("#pp-cards")) return;
    const row = el(`<div id="pp-cards" class="pp-no-tr">
      <div class="pp-card pp-net"><div class="pp-card-head"><span><i class="fa-solid fa-wifi"></i> ${T("אינטרנט", "Internet")}</span><span class="pp-status pp-st-idle" data-st>…</span></div>
        <div class="pp-net-nums"><div><b data-ping>–</b><small>${T("פינג (ms)", "ping (ms)")}</small></div><div><b data-dns>–</b><small>${T("DNS (ms)", "DNS (ms)")}</small></div><div><b data-up>–</b><small>${T("זמינות שעה", "uptime 1h")}</small></div></div>
        <div data-spark></div></div>
      <button class="pp-card pp-sec" type="button"><div class="pp-card-head"><span><i class="fa-solid fa-shield-halved"></i> ${T("ציון אבטחה", "Security score")}</span><i class="fa-solid fa-chevron-${HE ? "left" : "right"} pp-muted"></i></div>
        <div class="pp-sec-body"><div class="pp-ring pp-ring-lg" data-ring style="--p:0"><span data-score>–</span></div><ul data-tips><li class="pp-muted">${T("בודק…", "Checking…")}</li></ul></div></button>
      <div class="pp-card pp-live"><div class="pp-card-head"><span><span class="pp-live-dot"></span> ${T("פעילות חיה", "Live activity")}</span><button class="pp-icon-btn pp-btn-xs" data-pause title="${T("השהה", "Pause")}"><i class="fa-solid fa-pause"></i></button></div>
        <ul class="pp-live-list" data-live><li class="pp-muted">${T("טוען…", "Loading…")}</li></ul></div>
    </div>`);
    const statRow = [...content.children].find((x) => x.classList && x.classList.contains("row") && x.querySelector(".small-box"));
    if (statRow) statRow.after(row); else content.appendChild(row);
    // internet
    async function loadNet() {
      try {
        const n = await api("net_status");
        const up = n.now.up;
        const st = row.querySelector("[data-st]");
        st.className = "pp-status " + (up ? "pp-st-good" : "pp-st-bad");
        st.textContent = up ? T("מחובר", "Online") : T("אין אינטרנט", "Offline");
        row.querySelector("[data-ping]").textContent = n.now.ping != null ? Math.round(n.now.ping) : "–";
        row.querySelector("[data-dns]").textContent = n.now.dns != null ? n.now.dns : "–";
        row.querySelector("[data-up]").textContent = n.uptime_pct + "%";
        row.querySelector("[data-spark]").innerHTML = sparkline(n.samples.map((x) => x.ping), 300, 46);
      } catch (e) { row.querySelector("[data-st]").textContent = "?"; }
    }
    // security
    async function loadSec() {
      try {
        const s = await api("security");
        const ring = row.querySelector("[data-ring]");
        ring.style.setProperty("--p", s.score);
        ring.closest(".pp-sec").classList.toggle("pp-warn", s.score < 80);
        ring.closest(".pp-sec").classList.toggle("pp-bad", s.score < 55);
        row.querySelector("[data-score]").textContent = s.score;
        const missing = s.items.filter((i) => !i.ok);
        row.querySelector("[data-tips]").innerHTML = missing.length
          ? missing.slice(0, 3).map((i) => `<li><i class="fa-solid fa-circle-exclamation"></i> ${esc(i.tip)}</li>`).join("")
          : `<li><i class="fa-solid fa-circle-check pp-ok"></i> ${T("הכל מוגן כמו שצריך", "Everything is well protected")}</li>`;
        row.querySelector(".pp-sec")._data = s;
      } catch (e) { /* ignore */ }
    }
    row.querySelector(".pp-sec").addEventListener("click", () => openSecurity(row.querySelector(".pp-sec")._data));
    // live feed straight from the Pi-hole API (same login)
    const apiUrl = (body.dataset.apiurl || "/api").replace(/\/$/, "");
    const BLOCKED = /GRAVITY|REGEX|DENYLIST|BLOCKED|SPECIAL/;
    let paused = false, lastId = 0;
    const liveList = row.querySelector("[data-live]");
    async function loadLive() {
      if (paused || document.hidden) return;
      try {
        const r = await fetch(apiUrl + "/queries?length=8&_=" + Date.now(), { credentials: "same-origin", headers: { "X-CSRF-TOKEN": csrf() } });
        const j = await r.json();
        const qs = (j.queries || []).slice(0, 8);
        liveList.innerHTML = qs.map((qq) => {
          const blocked = BLOCKED.test(qq.status || "");
          const cached = /CACHE/.test(qq.status || "");
          const who = (qq.client && (qq.client.name || qq.client.ip)) || "";
          const fresh = qq.id > lastId && lastId ? " pp-new" : "";
          return `<li class="${blocked ? "pp-blk" : ""}${fresh}"><i class="fa-solid ${blocked ? "fa-ban" : cached ? "fa-bolt" : "fa-check"}"></i><span class="pp-ltr" dir="ltr">${esc(qq.domain)}</span><small>${esc(who.replace(/\.lan$/, ""))}</small></li>`;
        }).join("") || `<li class="pp-muted">${T("אין פעילות", "No activity")}</li>`;
        if (qs[0]) lastId = Math.max(lastId, qs[0].id);
      } catch (e) { /* ignore */ }
    }
    row.querySelector("[data-pause]").addEventListener("click", (e) => {
      paused = !paused;
      e.currentTarget.innerHTML = `<i class="fa-solid ${paused ? "fa-play" : "fa-pause"}"></i>`;
      row.querySelector(".pp-live-dot").classList.toggle("off", paused);
      if (!paused) loadLive();
    });
    loadNet(); loadSec(); loadLive();
    let lastNet = Date.now(), lastSec = Date.now();
    setInterval(() => { if (!document.hidden) { lastNet = Date.now(); loadNet(); } }, 60000);
    setInterval(() => { if (!document.hidden) { lastSec = Date.now(); loadSec(); } }, 300000);
    setInterval(loadLive, 4000);
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) return;
      loadLive();
      if (Date.now() - lastNet > 60000) { lastNet = Date.now(); loadNet(); }
      if (Date.now() - lastSec > 300000) { lastSec = Date.now(); loadSec(); }
    });
  }
  // vertical bars; each value is [total, blocked]
  const fmtShort = (n) => new Intl.NumberFormat(HE ? "he-IL" : "en-US", { notation: "compact", maximumFractionDigits: 1 }).format(n || 0);
  function miniBars(vals, labels, cls, showVals) {
    const max = Math.max(1, ...vals.map((v) => v[0]));
    return `<div class="pp-bars ${cls || ""}">${vals.map((v, i) => `<div class="pp-bar" title="${esc(labels ? labels[i] : "")}: ${fmtNum(v[0])}${v[1] ? ` · ${T("נחסמו", "blocked")} ${fmtNum(v[1])}` : ""}">
      ${showVals ? `<em>${fmtShort(v[0])}</em>` : ""}<span style="height:${Math.max(2, Math.round(v[0] / max * 100))}%"><i style="height:${v[0] ? Math.round(v[1] / v[0] * 100) : 0}%"></i></span>${labels ? `<small>${esc(labels[i])}</small>` : ""}</div>`).join("")}</div>`;
  }

  // per-device: what it talked to in the last 24 hours
  function deviceDetail(d) {
    const box = el(`<div class="pp-detail"><div class="pp-skeleton"></div><div class="pp-skeleton short"></div></div>`);
    api("device_detail", { ip: d.ip }).then((r) => {
      if (!r.total) { box.innerHTML = `<p class="pp-muted pp-small">${T("אין פעילות DNS ב-24 השעות האחרונות.", "No DNS activity in the last 24 hours.")}</p>`; return; }
      const row = (x, blocked) => `<li><span class="pp-ltr" dir="ltr">${esc(x.domain)}</span><small>${fmtNum(x.count)}</small>${blocked ? `<button class="pp-icon-btn pp-btn-xs pp-tmp-btn" data-tmp="${esc(x.domain)}" title="${T("פתח ל-10 דקות", "Allow for 10 minutes")}" aria-label="${T("פתח ל-10 דקות", "Allow for 10 minutes")}"><i class="fa-solid fa-clock"></i></button>` : `<button class="pp-icon-btn pp-btn-xs" data-deny="${esc(x.domain)}" title="${T("חסום את האתר", "Block this site")}" aria-label="${T("חסום את האתר", "Block this site")}"><i class="fa-solid fa-ban"></i></button>`}</li>`;
      box.innerHTML = `<div class="pp-detail-nums"><div><b>${fmtNum(r.total)}${r.capped ? "+" : ""}</b><small>${T("בקשות ב-24 שעות", "requests in 24h")}</small></div>
          <div><b class="pp-bad-num">${fmtNum(r.blocked)}</b><small>${T("נחסמו", "blocked")} (${r.pct}%)</small></div></div>
        ${miniBars(r.hours.map((h) => [h, 0]), r.hours.map((_, i) => `${String(i).padStart(2, "0")}:00`), "pp-bars-hours")}<div class="pp-hours-axis" dir="ltr"><span>00:00</span><span>06:00</span><span>12:00</span><span>18:00</span><span>23:00</span></div>
        <div class="pp-detail-lists"><div><h6>${T("האתרים שהוא פונה אליהם הכי הרבה", "Sites it talks to most")}</h6><ul class="pp-dlist">${r.top.map((x) => row(x, false)).join("")}</ul></div>
        ${r.top_blocked.length ? `<div><h6>${T("מה נחסם לו", "What got blocked")}</h6><ul class="pp-dlist pp-dlist-blk">${r.top_blocked.map((x) => row(x, true)).join("")}</ul></div>` : ""}</div>`;
      box.querySelectorAll("[data-tmp]").forEach((b) => b.addEventListener("click", async () => {
        try { await api("temp_allow_add", { domain: b.dataset.tmp, minutes: 10 }); toast(T("פתוח ל-10 דקות, ואז נחסם שוב לבד", "Open for 10 minutes, then blocked again by itself"), "ok"); b.closest("li").classList.add("pp-dl-open"); b.remove(); }
        catch (e) { toast(e.message, "err"); }
      }));
      box.querySelectorAll("[data-deny]").forEach((b) => b.addEventListener("click", async () => {
        const dom = b.dataset.deny;
        if (!(await confirmBox(T("לחסום את האתר?", "Block this site?"), `${dom} ${T("ייחסם לכל המכשירים בבית.", "will be blocked for every device at home.")}`, T("חסום", "Block"), true))) return;
        try { await api("action", { action: "deny_domain", domain: dom }); toast(T("האתר נחסם", "Site blocked"), "ok"); b.closest("li").classList.add("pp-dl-done"); b.remove(); }
        catch (e) { toast(e.message, "err"); }
      }));
    }).catch((e) => { box.innerHTML = `<p class="pp-err">${esc(e.message)}</p>`; });
    return box;
  }

  // dashboard: the last 7 days at a glance
  function injectWeekly(content) {
    if ($("#pp-week")) return;
    const card = el(`<div id="pp-week" class="pp-card pp-week pp-no-tr"><div class="pp-card-head"><span><i class="fa-solid fa-calendar-week"></i> ${T("השבוע ברשת", "This week on your network")}</span><span class="pp-muted pp-small" data-sum></span></div>
      <div class="pp-week-body"><div data-bars><div class="pp-skeleton tall"></div></div><div class="pp-week-side" data-side><div class="pp-skeleton"></div><div class="pp-skeleton short"></div></div></div></div>`);
    const after = $("#pp-cards");
    if (after) after.after(card); else content.appendChild(card);
    api("weekly").then((w) => {
      const dayFmt = new Intl.DateTimeFormat(HE ? "he-IL" : "en-US", { weekday: "short" });
      card.querySelector("[data-sum]").textContent = `${fmtNum(w.total)} ${T("בקשות", "requests")} · ${w.pct}% ${T("נחסמו", "blocked")}`;
      card.querySelector("[data-bars]").innerHTML = miniBars(w.days.map((x) => [x.total, x.blocked]), w.days.map((x) => dayFmt.format(new Date(x.date + "T12:00:00"))), "pp-bars-week", true)
        + `<div class="pp-legend"><span><i class="pp-lg-all"></i>${T("כל הבקשות", "All requests")}</span><span><i class="pp-lg-blk"></i>${T("נחסמו", "Blocked")}</span></div>`;
      const busy = w.busiest_hour != null ? `<div class="pp-week-fact"><i class="fa-solid fa-clock"></i><span>${T("השעה הכי עמוסה", "Busiest hour")}<b dir="ltr">${String(w.busiest_hour).padStart(2, "0")}:00</b></span></div>` : "";
      card.querySelector("[data-side]").innerHTML = `${busy}
        <div class="pp-week-lists"><div><h6>${T("הכי נחסם השבוע", "Most blocked this week")}</h6><ol class="pp-rank">${w.top_blocked.map((x) => `<li><span class="pp-ltr" dir="ltr">${esc(x.domain)}</span><small>${fmtShort(x.count)}</small></li>`).join("") || `<li class="pp-muted">–</li>`}</ol></div>
        <div><h6>${T("המכשירים הכי פעילים", "Most active devices")}</h6><ol class="pp-rank">${w.top_clients.map((x) => `<li><span>${esc(x.name)}</span><small>${fmtShort(x.count)}</small></li>`).join("") || `<li class="pp-muted">–</li>`}</ol></div></div>`;
    }).catch(() => card.remove());
  }

  function openSecurity(s) {
    const c = el(`<div class="pp-security pp-no-tr"><div class="pp-sec-top"><div class="pp-ring pp-ring-lg" style="--p:${s ? s.score : 0}"><span>${s ? s.score : "–"}</span></div>
      <div><h4>${T("ציון אבטחה", "Security score")}</h4><p class="pp-muted">${T("כמה הרשת והשרת מוגנים. כל סעיף שחסר מוריד נקודות.", "How well the network and server are protected. Each missing item costs points.")}</p></div></div>
      <div class="pp-checks">${s ? s.items.map((i) => `<div class="pp-chk pp-lv-${i.ok ? "ok" : "warn"}"><i class="fa-solid ${i.ok ? "fa-circle-check" : "fa-triangle-exclamation"}"></i><span>${esc(i.label)}${i.ok ? "" : `<small class="pp-muted"> · ${esc(i.tip)}</small>`}</span><b class="pp-muted pp-small">${i.got}/${i.pts}</b></div>`).join("") : ""}</div>
      <div class="pp-row-end pp-gap"><button class="pp-btn pp-btn-ghost" data-atk><i class="fa-solid fa-crosshairs"></i> ${T("בדוק במצב תקיפה", "Test in attack mode")}</button><button class="pp-btn pp-btn-ghost" data-ai><i class="fa-solid fa-wand-magic-sparkles"></i> ${T("איך משפרים את הציון?", "How do I improve it?")}</button></div></div>`);
    openPanel("security", T("ציון אבטחה", "Security score"), "fa-shield-halved", c);
    c.querySelector("[data-atk]").addEventListener("click", () => { closePanel(); setTimeout(openAttack, 280); });
    c.querySelector("[data-ai]").addEventListener("click", () => { closePanel(); setTimeout(() => askAI(T("איך אני משפר את ציון האבטחה של הרשת? תן צעדים פשוטים.", "How can I improve my network security score? Give simple steps.")), 280); });
  }

  // ------------------------------------------------------------------ AI chat
  const chat = { history: [] };
  try { chat.history = JSON.parse(sessionStorage.getItem("pp_chat") || "[]"); } catch (e) { chat.history = []; }
  const saveChat = () => { try { sessionStorage.setItem("pp_chat", JSON.stringify(chat.history.slice(-30))); } catch (e) { /* ignore */ } };
  const ACTION_LABEL = {
    allow_domain: (a) => T(`לפתוח את ${a.domain}`, `Allow ${a.domain}`),
    deny_domain: (a) => T(`לחסום את ${a.domain}`, `Block ${a.domain}`),
    pause_blocking: (a) => T(`להשהות חסימה ל-${a.minutes || 5} דקות`, `Pause blocking ${a.minutes || 5} min`),
    resume_blocking: () => T("להפעיל חסימה מחדש", "Resume blocking"),
    block_device: (a) => T(`לנתק אינטרנט ל-${a.name || a.ip}${a.minutes ? ` ל-${a.minutes} דק'` : ""}`, `Cut internet for ${a.name || a.ip}`),
    unblock_device: (a) => T(`לחבר מחדש את ${a.name || a.ip}`, `Reconnect ${a.name || a.ip}`),
    update_gravity: () => T("לעדכן את רשימות החסימה", "Update blocklists"),
    restart_dns: () => T("להפעיל מחדש את ה-DNS", "Restart DNS"),
  };
  function trimHistory(h) {
    const out = []; let size = 0;
    for (let i = h.length - 1; i >= 0 && out.length < 12; i--) {
      const c = h[i].content.length > 1500 ? h[i].content.slice(0, 1500) + "…" : h[i].content;
      size += c.length; if (size > 5000 && out.length) break;
      out.unshift({ role: h[i].role, content: c });
    }
    return out;
  }
  function openAI() {
    const c = el(`<div class="pp-chat pp-no-tr">
      <div class="pp-chat-log" aria-live="polite"></div>
      <div class="pp-suggest"></div>
      <form class="pp-chat-form"><textarea rows="1" placeholder="${T("שאל אותי כל דבר על הרשת והשרת...", "Ask anything about your network...")}" aria-label="${T("הודעה", "Message")}"></textarea>
      <button class="pp-btn pp-btn-primary pp-send" type="submit" aria-label="${T("שלח", "Send")}"><i class="fa-solid fa-paper-plane"></i></button></form>
      <div class="pp-chat-foot"><button class="pp-link" data-clear>${T("שיחה חדשה", "New chat")}</button><span class="pp-muted pp-provider"></span></div>
    </div>`);
    const p = openPanel("ai", T("עוזר AI", "AI assistant"), "fa-wand-magic-sparkles", c, { wide: true });
    const log = c.querySelector(".pp-chat-log"), ta = c.querySelector("textarea"), form = c.querySelector("form");
    const sugg = [T("תן לי סיכום של היום", "Summarize today"), T("למה האתר ynet.co.il לא עובד?", "Why doesn't a site work?"),
      T("איזה מכשיר הכי פעיל היום?", "Which device is most active?"), T("יש משהו חשוד ברשת?", "Anything suspicious?"), T("מה מצב השרת?", "How is the server?")];
    const sg = c.querySelector(".pp-suggest");
    sugg.forEach((s) => { const b = el(`<button class="pp-chip-btn" type="button"></button>`); b.textContent = s; b.addEventListener("click", () => send(s)); sg.appendChild(b); });
    function bubble(role, html) {
      const b = el(`<div class="pp-msg pp-msg-${role}"><div class="pp-msg-body"></div></div>`);
      b.querySelector(".pp-msg-body").innerHTML = html;
      log.appendChild(b);
      log.scrollTop = log.scrollHeight;
      return b;
    }
    function renderActions(container, actions) {
      if (!actions || !actions.length) return;
      const wrap = el('<div class="pp-actions"></div>');
      for (const a of actions) {
        const label = (ACTION_LABEL[a.action] || (() => a.action))(a);
        const card = el(`<div class="pp-action"><div><b>${esc(label)}</b><p>${esc(a.reason || "")}</p></div>
          <div class="pp-row-end"><button class="pp-btn pp-btn-ghost pp-btn-sm" data-no>${T("לא", "No")}</button><button class="pp-btn pp-btn-primary pp-btn-sm" data-yes>${T("אשר ובצע", "Confirm")}</button></div></div>`);
        card.querySelector("[data-no]").addEventListener("click", () => { card.classList.add("pp-done"); card.querySelector(".pp-row-end").innerHTML = `<span class="pp-muted">${T("בוטל", "Dismissed")}</span>`; });
        card.querySelector("[data-yes]").addEventListener("click", async (e) => {
          e.target.disabled = true;
          try {
            await api("action", a);
            card.classList.add("pp-done");
            card.querySelector(".pp-row-end").innerHTML = `<span class="pp-ok"><i class="fa-solid fa-check"></i> ${T("בוצע", "Done")}</span>`;
            chat.history.push({ role: "user", content: T(`[המשתמש אישר ובוצע: ${label}]`, `[User confirmed: ${label}]`) }); saveChat();
          } catch (err) { e.target.disabled = false; toast(err.message, "err"); }
        });
        wrap.appendChild(card);
      }
      container.appendChild(wrap);
    }
    function renderHistory() {
      log.innerHTML = "";
      if (!chat.history.length) {
        bubble("assistant", md(T("היי! אני **עוזר ה-AI** 🤖\nאני יכול לבדוק למה אתר חסום, להראות מי פעיל ברשת, לבדוק את בריאות השרת ולהציע תיקונים. כל שינוי מתבצע רק אחרי שתאשר.", "Hi! I'm **the AI assistant**. I can check why a site is blocked, see who's active and suggest fixes. Changes happen only after you confirm.")));
        sg.style.display = "";
      } else sg.style.display = "none";
      for (const m of chat.history) if (!/^\[/.test(m.content)) bubble(m.role, m.role === "user" ? textHtml(m.content) : md(m.content));
    }
    async function send(text) {
      text = (text || "").trim(); if (!text) return;
      sg.style.display = "none";
      chat.history.push({ role: "user", content: text }); saveChat();
      bubble("user", textHtml(text));
      ta.value = ""; ta.style.height = "";
      const typing = bubble("assistant", '<div class="pp-typing"><span></span><span></span><span></span></div><small class="pp-wait-note pp-muted" hidden></small>');
      const note = typing.querySelector(".pp-wait-note");
      const t1 = setTimeout(() => { note.hidden = false; note.textContent = T("בודק נתונים מהשרת…", "Checking data on the server…"); }, 4000);
      const t2 = setTimeout(() => { note.textContent = T("ממתין לתור פנוי אצל ספק ה-AI החינמי… (עד דקה)", "Waiting for a free slot at the free AI provider… (up to a minute)"); }, 12000);
      form.querySelector("button").disabled = true;
      try {
        const r = await api("ai_chat", { messages: trimHistory(chat.history) });
        clearTimeout(t1); clearTimeout(t2);
        typing.remove();
        if (r.need_key) { chat.history.pop(); saveChat(); bubble("assistant", md(T("כדי שאוכל לענות צריך לחבר ספק AI חינמי. זה לוקח דקה:", "Connect a free AI provider first:"))); log.lastChild.querySelector(".pp-msg-body").appendChild(keySetup(() => { closePanel(); openAI(); })); return; }
        chat.history.push({ role: "assistant", content: r.reply }); saveChat();
        const b = bubble("assistant", md(r.reply));
        renderActions(b.querySelector(".pp-msg-body"), r.actions);
        if (r.provider) c.querySelector(".pp-provider").textContent = T("ענה: ", "Answered by: ") + r.provider;
        log.scrollTop = log.scrollHeight;
      } catch (err) {
        clearTimeout(t1); clearTimeout(t2);
        typing.remove(); chat.history.pop(); saveChat();
        bubble("assistant", `<p class="pp-err"><i class="fa-solid fa-triangle-exclamation"></i> ${esc(err.message)}</p>`);
      } finally { form.querySelector("button").disabled = false; ta.focus(); }
    }
    form.addEventListener("submit", (e) => { e.preventDefault(); send(ta.value); });
    ta.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(ta.value); } });
    ta.addEventListener("input", () => { ta.style.height = ""; ta.style.height = Math.min(ta.scrollHeight, 140) + "px"; });
    c.querySelector("[data-clear]").addEventListener("click", () => { chat.history = []; saveChat(); renderHistory(); });
    renderHistory();
    api("ai_config").then((cfg) => {
      const el2 = c.querySelector(".pp-provider");
      el2.textContent = cfg.mode === "auto" ? T(`מצב אוטומטי · ${cfg.chain.length} ספקים זמינים`, `Auto · ${cfg.chain.length} providers`) : (cfg.providers[cfg.mode] || {}).name || cfg.mode;
    }).catch(() => {});
    return p;
  }

  // Add or change the key/model of one provider. Calls onSaved after a successful test.
  function keySetup(onSaved, only) {
    const box = el(`<div class="pp-keysetup">
      <label>${T("ספק", "Provider")}<select class="pp-input" data-prov></select></label>
      <ol class="pp-steps" data-steps><li>${T("פתח את", "Open")} <a target="_blank" rel="noopener" data-link></a> ${T("והירשם (חינם)", "and sign up (free)")}</li>
      <li>${T("צור מפתח API והעתק אותו", "Create an API key and copy it")}</li><li>${T("הדבק אותו כאן:", "Paste it here:")}</li></ol>
      <input class="pp-input" dir="ltr" data-url placeholder="https://my-server/v1/chat/completions" hidden>
      <input class="pp-input" type="password" dir="ltr" data-key placeholder="API key" autocomplete="off">
      <input class="pp-input" dir="ltr" data-model placeholder="model">
      <div class="pp-row-end"><button class="pp-btn pp-btn-primary" data-save>${T("שמור ובדוק", "Save & test")}</button></div>
      <p class="pp-muted pp-small">${T("המפתח נשמר רק בשרת שלך. במסלולים חינמיים הספק עשוי להשתמש בשאלות לשיפור המודלים, אז אל תכתוב בצ'אט פרטים רגישים.", "Keys are stored only on your server. Free tiers may use prompts for training.")}</p>
    </div>`);
    const sel = box.querySelector("[data-prov]"), link = box.querySelector("[data-link]");
    const urlIn = box.querySelector("[data-url]"), keyIn = box.querySelector("[data-key]"), modelIn = box.querySelector("[data-model]");
    let cfg = null;
    const upd = () => {
      const pr = cfg.providers[sel.value], custom = sel.value === "custom";
      box.querySelector("[data-steps]").hidden = custom || pr.keyless;
      urlIn.hidden = !custom;
      keyIn.placeholder = custom || pr.keyless ? T("מפתח (לא חובה)", "Key (optional)") : "API key";
      link.href = pr.signup; link.textContent = (pr.signup || "").replace("https://", "");
      modelIn.placeholder = T("מודל (ריק = ", "model (empty = ") + (pr.default_model || "default") + ")";
      modelIn.value = custom ? cfg.custom.model : pr.model;
      if (custom) urlIn.value = cfg.custom.url;
    };
    api("ai_config").then((c) => {
      cfg = c;
      for (const k of c.order) if (!only || k === only) sel.appendChild(el(`<option value="${k}">${esc(c.providers[k].name)}</option>`));
      if (only) sel.value = only;
      sel.addEventListener("change", upd); upd();
    }).catch((e) => toast(e.message, "err"));
    box.querySelector("[data-save]").addEventListener("click", async (e) => {
      const prov = sel.value, key = keyIn.value.trim(), pr = cfg && cfg.providers[prov];
      if (!pr) return;
      if (prov === "custom" && !urlIn.value.trim()) return toast(T("הזן כתובת שרת", "Enter a server URL"), "err");
      if (!key && !pr.keyless && prov !== "custom" && !pr.has_key) return toast(T("הדבק מפתח קודם", "Paste a key first"), "err");
      e.target.disabled = true;
      try {
        const body = { provider: prov, model: modelIn.value.trim() };
        if (key) body.key = key;
        if (prov === "custom") body.url = urlIn.value.trim();
        await api("ai_config_set", body);
        const t = await api("ai_test", { provider: prov });
        toast(T("עובד ✓ ", "Works ✓ ") + t.provider + ": " + (t.reply || ""), "ok");
        if (onSaved) onSaved();
      } catch (err) { toast(err.message, "err"); }
      finally { e.target.disabled = false; }
    });
    return box;
  }

  // ------------------------------------------------------------------ domain check
  function friendlyList(addr) {
    const a = (addr || "").toLowerCase();
    const map = [["porn", T("אתרי פורנו", "Adult content")], ["gambling", T("הימורים", "Gambling")], ["phishing", T("פישינג", "Phishing")],
      ["scam", T("הונאות", "Scams")], ["ransomware", T("כופרה", "Ransomware")], ["malware", T("נוזקות", "Malware")], ["malicious", T("אתרים זדוניים", "Malicious")],
      ["smart", T("טלוויזיות חכמות", "Smart TV")], ["lg", "LG TV"], ["stevenblack", T("פרסומות ומעקב", "Ads & tracking")]];
    for (const [k, v] of map) if (a.includes(k)) return v;
    return T("רשימת חסימה", "Blocklist");
  }
  // ------------------------------------------------------------------ VirusTotal: is the site safe, and should it be opened
  function openVirusTotal(initial) {
    const c = el(`<div class="pp-check pp-no-tr">
      <p class="pp-muted">${T("האתר נשלח ל-VirusTotal, ועשרות מנועי אבטחה בודקים אותו. אם הוא נקי, אפשר להחריג אותו מהחסימה.", "The site is sent to VirusTotal and checked by dozens of security engines. If it is clean, you can exempt it from blocking.")}</p>
      <form class="pp-row"><input class="pp-input" dir="ltr" placeholder="example.com" value="${esc(initial || "")}" aria-label="${T("אתר", "Site")}"><button class="pp-btn pp-btn-primary">${T("בדוק", "Check")}</button></form>
      <div class="pp-check-result" aria-live="polite"></div><div data-foot></div></div>`);
    openPanel("virustotal", T("בדיקת VirusTotal", "VirusTotal check"), "fa-virus-slash", c);
    const res = c.querySelector(".pp-check-result"), inp = c.querySelector("form input"), foot = c.querySelector("[data-foot]");
    let turn = 0;
    const gui = (d) => `<a class="pp-btn pp-btn-ghost" href="https://www.virustotal.com/gui/domain/${encodeURIComponent(d)}" target="_blank" rel="noopener">${T("פתח ב-VirusTotal", "Open on VirusTotal")}</a>`;
    const head = (cls, icon, d, text) => `<div class="pp-verdict ${cls}"><i class="fa-solid ${icon}"></i><div><b dir="ltr">${esc(d)}</b><span>${text}</span></div></div>`;
    function askKey(d) {
      foot.innerHTML = "";
      res.innerHTML = `<h5>${T("חיבור חד-פעמי", "One-time setup")}</h5><ol class="pp-steps">
        <li>${T("הירשם בחינם או התחבר ב-", "Sign up (free) or sign in at ")}<a href="https://www.virustotal.com/gui/join-us" target="_blank" rel="noopener">virustotal.com</a></li>
        <li>${T("פתח את ", "Open ")}<a href="https://www.virustotal.com/gui/my-apikey" target="_blank" rel="noopener">${T("דף המפתח שלך", "your key page")}</a>${T(" והעתק את המפתח", " and copy the key")}</li><li>${T("הדבק אותו כאן:", "Paste it here:")}</li></ol>
        <form data-keyform><input class="pp-input" type="password" dir="ltr" autocomplete="off" placeholder="API key" aria-label="API key"><div class="pp-row-end pp-gap"><button class="pp-btn pp-btn-primary">${T("שמור", "Save")}</button></div></form>
        <p class="pp-muted pp-small">${T("המפתח נשמר רק בשרת שלך. מפתח חינמי מספיק ל-4 פניות בדקה ו-500 ביום, לשימוש אישי.", "The key is kept only on your server. A free key allows 4 requests a minute and 500 a day, for personal use.")}</p>
        ${d ? `<div class="pp-row"><span class="pp-muted pp-small">${T("בלי מפתח אפשר לבדוק ידנית:", "Without a key you can check by hand:")}</span> ${gui(d)}</div>` : ""}`;
      res.querySelector("[data-keyform]").addEventListener("submit", async (e) => {
        e.preventDefault();
        const b = e.target.querySelector("button"), k = e.target.querySelector("input").value.trim();
        if (!k) return;
        b.disabled = true;
        try { await api("vt_key", { key: k }); toast(T("המפתח נשמר", "Key saved"), "ok"); res.innerHTML = ""; footer(true); if (inp.value.trim()) run(); }
        catch (err) { toast(err.message, "err"); b.disabled = false; }
      });
    }
    function footer(ready) {
      foot.innerHTML = ready ? `<p class="pp-muted pp-small">${T("שם האתר שתבדוק נשלח ל-VirusTotal, והתוצאה שם גלויה לכולם.", "The name of the site you check is sent to VirusTotal, and the result there is public.")} <button class="pp-link" data-rm>${T("הסר מפתח", "Remove key")}</button></p>` : "";
      const rm = foot.querySelector("[data-rm]");
      if (rm) rm.addEventListener("click", async () => {
        if (!(await confirmBox(T("להסיר את המפתח?", "Remove key?"), "VirusTotal", T("הסר", "Remove"), true))) return;
        try { await api("vt_key", { remove: true }); turn++; askKey(inp.value.trim()); } catch (e) { toast(e.message, "err"); }
      });
    }
    function show(r) {
      const who = `<p class="pp-small"><bdi>${esc(r.flagged.join(", "))}</bdi></p>`;
      const n = r.flagged_n, of = r.total;
      let h = "";
      if (r.verdict === "bad") h = head("pp-bad", "fa-virus", r.domain, T(`מסוכן: ${n} מתוך ${of} מנועים מזהירים ממנו`, `Dangerous: ${n} of ${of} engines warn about it`)) + who + `<p>${T("לא מומלץ לפתוח אותו, ולכן אין כאן אפשרות החרגה.", "Opening it is not recommended, so it can't be exempted here.")}</p>`;
      else if (r.verdict === "doubt") h = head("pp-warnv", "fa-triangle-exclamation", r.domain, n === 1 ? T(`לא ודאי: מנוע אחד מתוך ${of} מזהיר ממנו`, `Not certain: 1 of ${of} engines warns about it`) : T(`לא ודאי: ${n} מתוך ${of} מנועים מזהירים ממנו`, `Not certain: ${n} of ${of} engines warn about it`)) + who + `<p>${T("זו יכולה להיות אזעקת שווא. בדוק את הפרטים ב-VirusTotal לפני שאתה פותח אותו.", "It may be a false alarm. Look at the details on VirusTotal before opening it.")}</p>`;
      else if (r.verdict === "unknown") h = head("pp-warnv", "fa-circle-question", r.domain, T("מעט מדי מנועים בדקו את האתר, אז אי אפשר לקבוע", "Too few engines checked the site to tell"));
      else {
        h = head("pp-good", "fa-circle-check", r.domain, T(`נקי: אף אחד מ-${of} המנועים לא מזהיר ממנו`, `Clean: none of the ${of} engines warn about it`));
        if (r.blocked.length) h += `<div class="pp-vt-ask"><b>${T("להחריג אותו מהחסימה?", "Exempt it from blocking?")}</b>
          <p class="pp-small">${r.why.length ? T("חסום אצלך בגלל: ", "Blocked here because of: ") + esc(r.why.join(", ")) + ". " : ""}${T("VirusTotal בודק אם האתר מסוכן, לא אם הוא מציג פרסומות או מתאים לילדים.", "VirusTotal checks whether a site is dangerous, not whether it shows ads or suits children.")}</p>
          <p class="pp-small">${T("ייפתח בכל המכשירים: ", "Will open on all devices: ")}<bdi dir="ltr">${esc(r.blocked.join(", "))}</bdi></p>
          <div class="pp-row"><button class="pp-btn pp-btn-primary" data-yes>${T("כן, החרג", "Yes, exempt it")}</button><button class="pp-btn pp-btn-ghost" data-no>${T("לא, השאר חסום", "No, keep it blocked")}</button></div></div>`;
        else h += `<p>${r.blocking_on ? T("הוא לא חסום אצלך, אז אין צורך להחריג אותו.", "It isn't blocked here, so there is nothing to exempt.") : T("החסימה כבויה כרגע, אז הוא פתוח.", "Blocking is switched off right now, so it is open.")}</p>`;
      }
      res.innerHTML = h + `<div class="pp-row-end pp-gap">${gui(r.domain)}</div>`;
      const ask = res.querySelector(".pp-vt-ask");
      if (!ask) return;
      ask.querySelector("[data-no]").addEventListener("click", () => { ask.innerHTML = `<p>${T("האתר נשאר חסום.", "The site stays blocked.")}</p>`; });
      ask.querySelector("[data-yes]").addEventListener("click", async (e) => {
        e.target.disabled = true;
        try {
          for (const d of r.blocked) await api("action", { action: "allow_domain", domain: d });
          ask.innerHTML = `<p><i class="fa-solid fa-circle-check"></i> ${T("האתר הוחרג. אם הוא עדיין לא נפתח, רענן את הדפדפן או חכה דקה.", "The site is exempt. If it still doesn't open, refresh the browser or wait a minute.")}</p>`;
          for (const d of r.blocked) api("unblock_request_done", { domain: d }).catch(() => {});
        } catch (err) { toast(err.message, "err"); e.target.disabled = false; }
      });
    }
    async function run() {
      const d = inp.value.trim(), my = ++turn, live = () => my === turn && c.isConnected;
      if (!d) return;
      res.innerHTML = `<p role="status"><i class="fa-solid fa-spinner fa-spin"></i> ${T("VirusTotal בודק את האתר. זה לוקח בדרך כלל עד דקה.", "VirusTotal is checking the site. This usually takes up to a minute.")}</p><div class="pp-skeleton"></div>`;
      const until = Date.now() + 4 * 60000, pause = (s) => new Promise((r) => setTimeout(r, s * 1000));
      try {
        let s = await api("vt_scan", { domain: d });
        while (s.busy && live() && Date.now() < until) { await pause(20); if (live()) s = await api("vt_scan", { domain: d }); }
        if (!live()) return;
        if (s.need_key) return askKey(s.domain);
        while (s.id && live() && Date.now() < until) {
          await pause(20);
          if (!live()) return;
          const r = await api("vt_result", { domain: s.domain, id: s.id });
          if (!live()) return;
          if (!r.wait) return show(r);
        }
        if (live()) res.innerHTML = `<p>${T("אין עדיין תשובה. ייתכן שהבדיקה מתעכבת או שנגמרו הפניות של המפתח להיום.", "No answer yet. The scan may be delayed, or the key's requests for today are used up.")}</p><div class="pp-row">${gui(s.domain)}</div>`;
      } catch (err) { if (live()) res.innerHTML = `<p class="pp-err">${esc(err.message)}</p>`; }
    }
    c.querySelector("form").addEventListener("submit", (e) => { e.preventDefault(); run(); });
    api("vt_status").then((s) => { if (!s.ready) askKey(initial || ""); else { footer(true); if (initial) run(); } }).catch((e) => { res.innerHTML = `<p class="pp-err">${esc(e.message)}</p>`; });
  }

  function openCheck(initial) {
    const c = el(`<div class="pp-check pp-no-tr">
      <p class="pp-muted">${T("הקלד אתר שלא נפתח, ואגיד לך אם Pi-hole חוסם אותו ולמה.", "Type a site that doesn't open and I'll tell you if and why it's blocked.")}</p>
      <form class="pp-row"><input class="pp-input" dir="ltr" placeholder="example.com" value="${esc(initial || "")}" aria-label="${T("אתר", "Site")}"><button class="pp-btn pp-btn-primary">${T("בדוק", "Check")}</button></form>
      <div class="pp-check-result"></div></div>`);
    openPanel("check", T("למה האתר חסום?", "Why is it blocked?"), "fa-magnifying-glass-chart", c);
    const res = c.querySelector(".pp-check-result"), inp = c.querySelector("input");
    async function run() {
      const d = inp.value.trim(); if (!d) return;
      res.innerHTML = '<div class="pp-skeleton"></div><div class="pp-skeleton short"></div>';
      try {
        const r = await api("check_domain", { domain: d });
        const V = { blocked: ["pp-bad", "fa-ban", T("חסום", "Blocked")], blocked_some: ["pp-warnv", "fa-user-lock", T("חסום רק לחלק מהמכשירים", "Blocked for some devices only")],
          allowed: ["pp-good", "fa-circle-check", T("מותר במפורש", "Explicitly allowed")], clean: ["pp-good", "fa-circle-check", T("לא חסום", "Not blocked")] }[r.verdict];
        let h = `<div class="pp-verdict ${V[0]}"><i class="fa-solid ${V[1]}"></i><div><b dir="ltr">${esc(r.domain)}</b><span>${V[2]}</span></div></div>`;
        if (r.categories && r.categories.length) h += `<div class="pp-cat-row">${r.categories.map((c) => `<span class="pp-cat-chip"><i class="fa-solid fa-tag"></i> ${esc(c.label)}</span>`).join("")}</div>`;
        if (r.summary) h += `<p class="pp-summary">${isolate(esc(r.summary))}</p>`;
        const blockLists = r.lists.filter((l) => l.type === "block" && l.enabled);
        const rules = r.rules.filter((x) => x.enabled);
        if (r.verdict !== "clean" && (blockLists.length || rules.length)) {
          h += `<h5>${T("פרטים", "Details")}</h5><ul class="pp-reasons">`;
          for (const l of blockLists) h += `<li><i class="fa-solid fa-list"></i> <b>${esc(friendlyList(l.address))}</b> <span class="pp-muted pp-ltr" dir="ltr">${esc((l.address || "").replace(/^https?:\/\//, "").slice(0, 70))}</span></li>`;
          for (const x of rules) h += `<li><i class="fa-solid ${x.type === "allow" ? "fa-check" : "fa-hand"}"></i> ${x.type === "allow" ? T("חוק היתר", "Allow rule") : T("חוק חסימה", "Block rule")} (${x.kind === "regex" ? "Regex" : T("מדויק", "exact")}): <code dir="ltr">${esc(x.domain)}</code> ${x.comment ? `<span class="pp-muted">${esc(x.comment)}</span>` : ""}</li>`;
          h += "</ul>";
        }
        h += '<div class="pp-row-end pp-gap">';
        if (r.verdict === "blocked" || r.verdict === "blocked_some") h += `<button class="pp-btn pp-btn-primary" data-tmp="10"><i class="fa-solid fa-clock"></i> ${T("פתח ל-10 דק'", "Allow for 10 min")}</button><button class="pp-btn pp-btn-ghost" data-tmp="60"><i class="fa-solid fa-clock"></i> ${T("לשעה", "For 1 hour")}</button><button class="pp-btn pp-btn-ghost" data-do="allow"><i class="fa-solid fa-unlock"></i> ${T("פתח לתמיד", "Allow for good")}</button>`;
        if (r.verdict === "clean" || r.verdict === "allowed") h += `<button class="pp-btn pp-btn-danger" data-do="deny"><i class="fa-solid fa-ban"></i> ${T("חסום את האתר", "Block site")}</button>`;
        h += `<button class="pp-btn pp-btn-ghost" data-do="vt"><i class="fa-solid fa-virus-slash"></i> ${T("בדוק ב-VirusTotal", "Check on VirusTotal")}</button>`;
        h += `<button class="pp-btn pp-btn-ghost" data-do="site"><i class="fa-solid fa-handshake"></i> ${T("אל תחסום פרסומות באתר", "Leave this site's ads alone")}</button>`;
        h += `<button class="pp-btn pp-btn-ghost" data-do="ai"><i class="fa-solid fa-wand-magic-sparkles"></i> ${T("שאל את ה-AI", "Ask AI")}</button></div>`;
        res.innerHTML = h;
        res.querySelectorAll("[data-tmp]").forEach((b) => b.addEventListener("click", async () => {
          b.disabled = true;
          try {
            await api("temp_allow_add", { domain: r.domain, minutes: +b.dataset.tmp });
            toast(T(`${r.domain} פתוח ל-${b.dataset.tmp === "60" ? "שעה" : "10 דקות"}, ואז נחסם שוב לבד. אולי צריך לרענן את הדפדפן.`, `${r.domain} is open for ${b.dataset.tmp === "60" ? "an hour" : "10 minutes"}, then blocked again by itself. You may need to refresh the browser.`), "ok");
            run(); renderTemp();
          } catch (err) { b.disabled = false; toast(err.message, "err"); }
        }));
        res.querySelectorAll("[data-do]").forEach((b) => b.addEventListener("click", async () => {
          const k = b.dataset.do;
          if (k === "site") { openSites(r.domain); return; }
          if (k === "vt") { openVirusTotal(r.domain); return; }
          if (k === "ai") { closePanel(); setTimeout(() => { openAI(); const ta = $(".pp-chat textarea"); if (ta) { ta.value = T(`למה האתר ${r.domain} חסום ומה עושים?`, `Why is ${r.domain} blocked?`); ta.focus(); } }, 280); return; }
          const ok = await confirmBox(k === "allow" ? T("לפתוח את האתר?", "Allow this site?") : T("לחסום את האתר?", "Block this site?"), r.domain, k === "allow" ? T("פתח", "Allow") : T("חסום", "Block"), k !== "allow");
          if (!ok) return;
          try { await api("action", { action: k === "allow" ? "allow_domain" : "deny_domain", domain: r.domain }); toast(k === "allow" ? T("האתר נפתח. ייתכן שצריך לרענן את הדפדפן.", "Allowed. Refresh your browser.") : T("האתר נחסם", "Blocked"), "ok"); run(); }
          catch (err) { toast(err.message, "err"); }
        }));
      } catch (err) { res.innerHTML = `<p class="pp-err">${esc(err.message)}</p>`; }
    }
    const tmpBox = el(`<div class="pp-temp"></div>`);
    c.querySelector("form").after(tmpBox);
    async function renderTemp() {
      let t; try { t = await api("temp_allow"); } catch (e) { return; }
      tmpBox.innerHTML = t.items.length ? `<div class="pp-temp-head"><i class="fa-solid fa-clock"></i> ${T("פתוחים זמנית", "Open for now")}</div>` + t.items.map((x) => `<div class="pp-temp-row"><span class="pp-ltr" dir="ltr">${esc(x.domain)}</span><small>${T("עוד", "")} ${Math.max(1, Math.round(x.left / 60))} ${T("דק'", "min left")}</small><button class="pp-link" data-end="${esc(x.domain)}">${T("חסום עכשיו", "Block now")}</button></div>`).join("") : "";
      tmpBox.querySelectorAll("[data-end]").forEach((b) => b.addEventListener("click", async () => {
        try { await api("temp_allow_end", { domain: b.dataset.end }); toast(T("נחסם שוב", "Blocked again"), "ok"); renderTemp(); } catch (e) { toast(e.message, "err"); }
      }));
    }
    renderTemp();
    c.querySelector("form").addEventListener("submit", (e) => { e.preventDefault(); run(); });
    if (initial) run();
  }

  // ------------------------------------------------------------------ devices
  function devIcon(d) {
    const s = (d.vendor + " " + d.name).toLowerCase();
    if (/tablet|ipad|טאבלט|אייפד/.test(s)) return "fa-tablet-screen-button";
    if (/iphone|android|galaxy|oneplus|oppo|realme|pixel|phone|טלפון|אייפון|פלאפון|נייד/.test(s)) return "fa-mobile-screen-button";
    if (/lg |lg electronics|lge|webos|\btv\b|טלוויזיה|roku|chromecast|android-?tv|bravia|philips/.test(s)) return "fa-tv";
    if (/xiaomi|huawei|samsung/.test(s)) return "fa-mobile-screen-button";
    if (/laptop|macbook|מחשב נייד|לפטופ/.test(s)) return "fa-laptop";
    if (/pc\b|desktop|מחשב|intel|asus|dell|lenovo|hewlett/.test(s)) return "fa-desktop";
    if (/apple|mac/.test(s)) return "fa-mobile-screen-button";
    if (/speaker|רמקול|echo|google home|nest|sonos/.test(s)) return "fa-volume-high";
    if (/vacuum|שואב|roborock|ecovacs|irobot/.test(s)) return "fa-robot";
    if (/sony|playstation|xbox|nintendo/.test(s)) return "fa-gamepad";
    if (/raspberry|espressif|tuya|shelly|sonoff|amazon|echo|google home|nest/.test(s)) return "fa-microchip";
    if (/print|epson|hp |canon|brother/.test(s)) return "fa-print";
    if (/router|tp-link|netgear|asus|zte|d-link|ubiquiti/.test(s)) return "fa-wifi";
    return "fa-laptop";
  }
  function openDevices() {
    const c = el(`<div class="pp-devices pp-no-tr">
      <div class="pp-row"><input class="pp-input" placeholder="${T("חיפוש מכשיר...", "Search device...")}" aria-label="${T("חיפוש", "Search")}"><button class="pp-icon-btn" data-reload title="${T("רענן", "Refresh")}"><i class="fa-solid fa-rotate"></i></button></div>
      <p class="pp-muted pp-small">${T("ניתוק אינטרנט עובד דרך ה-DNS של Pi-hole. מכשיר שמשתמש ב-DNS אחר (למשל DNS מאובטח בדפדפן או ממסר פרטי של אפל) עלול לעקוף אותו.", "Cutting internet works via Pi-hole DNS; devices using other DNS may bypass it.")}</p>
      <div class="pp-pause"></div>
      <div class="pp-dev-grid"><div class="pp-skeleton tall"></div><div class="pp-skeleton tall"></div><div class="pp-skeleton tall"></div></div></div>`);
    openPanel("devices", T("מכשירים בבית", "Home devices"), "fa-mobile-screen-button", c, { wide: true });
    const grid = c.querySelector(".pp-dev-grid"), search = c.querySelector("input");
    let list = [];
    function render() {
      const f = search.value.trim().toLowerCase();
      const items = list.filter((d) => !f || (d.name + d.ip + d.vendor + d.mac).toLowerCase().includes(f));
      if (!items.length) { grid.innerHTML = `<p class="pp-muted">${T("לא נמצאו מכשירים", "No devices found")}</p>`; return; }
      grid.innerHTML = "";
      for (const d of items) {
        const online = Date.now() / 1000 - d.last < 600;
        const card = el(`<div class="pp-dev ${d.blocked ? "pp-dev-blocked" : ""}">
          <div class="pp-dev-top"><span class="pp-dev-icon"><i class="fa-solid ${devIcon(d)}"></i></span>
          <div class="pp-dev-id"><b>${esc(d.name || d.vendor || T("מכשיר לא מזוהה", "Unknown device"))} <button class="pp-rename" title="${T("תן שם למכשיר", "Rename")}" aria-label="${T("תן שם למכשיר", "Rename")}"><i class="fa-solid fa-pen"></i></button>${d.first && Date.now() / 1000 - d.first < 86400 ? ` <span class="pp-new-badge">${T("חדש", "New")}</span>` : ""}</b><span dir="ltr">${esc(d.ip)}</span></div>
          <span class="pp-status ${d.blocked ? "pp-st-bad" : online ? "pp-st-good" : "pp-st-idle"}">${d.pending ? T("ממתין לאישור", "Waiting") : d.blocked ? T("מנותק", "Cut off") : online ? T("פעיל", "Online") : T("לא פעיל", "Idle")}</span></div>
          <div class="pp-dev-meta"><span dir="ltr">${esc(d.vendor || "")}</span><span>${T("פעילות", "Seen")}: ${ago(d.last)}</span>${d.blocked && d.until ? `<span>${T("יחובר", "Back")}: ${new Date(d.until * 1000).toLocaleTimeString(HE ? "he-IL" : "en-US", { hour: "2-digit", minute: "2-digit" })}</span>` : ""}</div>
          ${d.focus ? `<div class="pp-sched-chip on pp-focus-chip"><i class="fa-solid fa-book-open"></i> ${T("מצב שיעורים עד", "Homework mode until")} <span dir="ltr">${new Date(d.focus.until * 1000).toLocaleTimeString(HE ? "he-IL" : "en-US", { hour: "2-digit", minute: "2-digit" })}</span> · ${esc(catText(d.focus.cats))}</div>` : ""}
          ${(d.safe || []).length ? `<div class="pp-sched-chip on"><i class="fa-solid fa-child-reaching"></i> ${d.safe.map((k) => k === "youtube" ? T("יוטיוב מוגבל", "Restricted YouTube") : T("חיפוש בטוח", "Safe search")).join(" · ")}</div>` : ""}
          ${(d.apps || []).length ? `<div class="pp-sched-chip on"><i class="fa-solid fa-ban"></i> ${T("חסום:", "Blocked:")} ${esc(d.apps.map((a) => a.name).join(", "))}</div>` : ""}
          ${schedOf(d) ? `<div class="pp-sched-chip ${schedOf(d).active ? "on" : ""}"><i class="fa-solid fa-moon"></i> ${T("זמן שינה", "Bedtime")} <span dir="ltr">${esc(schedOf(d).start)}–${esc(schedOf(d).end)}</span> · ${esc(daysText(schedOf(d).days))}${schedOf(d).active ? " · " + T("פעיל עכשיו", "on now") : ""}</div>` : ""}
          <div class="pp-dev-actions"></div><div class="pp-sched-edit"></div></div>`);
        card.querySelector(".pp-rename").addEventListener("click", () => {
          const b = card.querySelector(".pp-dev-id b");
          const inp = el(`<input class="pp-input pp-rename-input" maxlength="40" placeholder="${T("למשל: הטלפון של נועה", "e.g. Kids tablet")}">`);
          inp.value = d.name || "";
          b.replaceWith(inp); inp.focus();
          const save = async () => {
            if (inp.dataset.done) return; inp.dataset.done = 1;
            try { await api("set_name", { mac: d.mac || "ip-" + d.ip, name: inp.value }); d.name = inp.value.trim(); toast(T("השם נשמר", "Saved"), "ok"); }
            catch (err) { toast(err.message, "err"); }
            render();
          };
          inp.addEventListener("keydown", (e) => { if (e.key === "Enter") save(); if (e.key === "Escape") render(); });
          inp.addEventListener("blur", save);
        });
        const acts = card.querySelector(".pp-dev-actions");
        if (d.pending) {
          const b = el(`<button class="pp-btn pp-btn-primary pp-btn-sm"><i class="fa-solid fa-check"></i> ${T("אשר את המכשיר", "Approve device")}</button>`);
          b.addEventListener("click", () => act({ action: "_approve", mac: d.mac }, T("המכשיר אושר", "Device approved")));
          acts.appendChild(b);
        } else if (d.blocked) {
          const b = el(`<button class="pp-btn pp-btn-primary pp-btn-sm"><i class="fa-solid fa-plug"></i> ${T("חבר מחדש", "Reconnect")}</button>`);
          b.addEventListener("click", () => act({ action: "unblock_device", ip: d.ip }, T("המכשיר חובר", "Reconnected")));
          acts.appendChild(b);
          if (d.by_schedule) for (const m of [15, 30, 60]) {
            const x = el(`<button class="pp-btn pp-btn-ghost pp-btn-sm"><i class="fa-solid fa-hourglass-half"></i> ${m === 60 ? T("עוד שעה", "1 more hour") : T(`עוד ${m} דק'`, `${m} more min`)}</button>`);
            x.addEventListener("click", () => act({ action: "_extra", ip: d.ip, minutes: m }, T("מחובר לעוד קצת, ואז זמן השינה ממשיך לבד", "Back for a while, then bedtime goes on by itself")));
            acts.appendChild(x);
          }
        } else {
          for (const [m, lab] of [[30, T("30 דק'", "30m")], [60, T("שעה", "1h")], [0, T("עד שאחבר", "Until I say")]]) {
            const b = el(`<button class="pp-btn pp-btn-ghost pp-btn-sm"><i class="fa-solid fa-power-off"></i> ${lab}</button>`);
            b.addEventListener("click", async () => {
              const ok = await confirmBox(T("לנתק אינטרנט?", "Cut internet?"), `${d.name || d.ip}${m ? T(` ל-${m} דקות`, ` for ${m} min`) : T(" עד שתחבר מחדש", " until reconnected")}`, T("נתק", "Cut off"), true);
              if (ok) act({ action: "block_device", ip: d.ip, minutes: m, name: d.name || d.vendor }, T("האינטרנט נותק", "Internet cut"));
            });
            acts.appendChild(b);
          }
        }
        if (!d.blocked) {
          const fb = el(`<button class="pp-btn ${d.focus ? "pp-btn-primary" : "pp-btn-ghost"} pp-btn-sm"><i class="fa-solid fa-book-open"></i> ${d.focus ? T("סיים שיעורים", "End homework") : T("מצב שיעורים", "Homework mode")}</button>`);
          fb.addEventListener("click", async () => {
            if (d.focus) return act({ action: "_focus_stop", ip: d.ip }, T("מצב שיעורים הסתיים", "Homework mode ended"));
            const ed = card.querySelector(".pp-sched-edit"); if (ed.firstChild) { ed.innerHTML = ""; return; }
            ed.appendChild(focusForm(d));
          });
          acts.appendChild(fb);
        }
        if (!d.blocked && !d.focus) {
          const ss = el(`<button class="pp-btn pp-btn-ghost pp-btn-sm"><i class="fa-solid fa-child-reaching"></i> ${T("חיפוש בטוח", "Safe search")}</button>`);
          ss.addEventListener("click", () => { const ed = card.querySelector(".pp-sched-edit"); if (ed.firstChild) ed.innerHTML = ""; else ed.appendChild(safeForm(d)); });
          acts.appendChild(ss);
          const ab = el(`<button class="pp-btn pp-btn-ghost pp-btn-sm"><i class="fa-solid fa-ban"></i> ${T("חסימת אפליקציות", "Block apps")}</button>`);
          ab.addEventListener("click", () => { const ed = card.querySelector(".pp-sched-edit"); if (ed.firstChild) ed.innerHTML = ""; else ed.appendChild(appsForm(d)); });
          acts.appendChild(ab);
        }
        if (d.pending) { grid.appendChild(card); continue; }
        const sb = el(`<button class="pp-btn pp-btn-ghost pp-btn-sm"><i class="fa-solid fa-moon"></i> ${schedOf(d) ? T("ערוך זמן שינה", "Edit bedtime") : T("זמן שינה", "Bedtime")}</button>`);
        sb.addEventListener("click", () => { const ed = card.querySelector(".pp-sched-edit"); if (ed.firstChild) ed.innerHTML = ""; else ed.appendChild(schedForm(d)); });
        acts.appendChild(sb);
        const db = el(`<button class="pp-btn pp-btn-ghost pp-btn-sm" aria-expanded="false"><i class="fa-solid fa-chart-simple"></i> ${T("מה הוא עושה?", "What's it doing?")}</button>`);
        db.addEventListener("click", () => {
          const ed = card.querySelector(".pp-sched-edit");
          if (ed.querySelector(".pp-detail")) { ed.innerHTML = ""; db.setAttribute("aria-expanded", "false"); return; }
          ed.innerHTML = ""; db.setAttribute("aria-expanded", "true");
          ed.appendChild(deviceDetail(d));
        });
        acts.appendChild(db);
        grid.appendChild(card);
      }
    }
    // ---- bedtime schedules
    const DAY_NAMES = HE ? ["א", "ב", "ג", "ד", "ה", "ו", "ש"] : ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"];
    const jsToPy = (j) => (j + 6) % 7; // backend days: Monday=0
    const schedOf = (d) => scheds.find((s) => s.ip === d.ip);
    function daysText(days) {
      if (!days || days.length === 7) return T("כל יום", "every day");
      const js = [0, 1, 2, 3, 4, 5, 6].filter((j) => days.includes(jsToPy(j)));
      if (js.join() === "0,1,2,3,4") return T("א׳–ה׳", "Sun–Thu");
      if (js.join() === "1,2,3,4,5") return T("ב׳–ו׳", "Mon–Fri");
      return js.map((j) => DAY_NAMES[j]).join(" ");
    }
    function schedForm(d) {
      const s = schedOf(d) || { start: "21:30", end: "07:00", days: [0, 1, 2, 3, 4, 5, 6] };
      const f = el(`<div class="pp-sched-form">
        <p class="pp-muted pp-small">${T("האינטרנט של המכשיר ינותק אוטומטית בשעות האלה, ויחזור בסופן.", "The device's internet is cut automatically during these hours and comes back afterwards.")}</p>
        <div class="pp-row"><label>${T("מ-", "From")} <input type="time" class="pp-input" data-s value="${esc(s.start)}"></label><label>${T("עד", "To")} <input type="time" class="pp-input" data-e value="${esc(s.end)}"></label></div>
        <div class="pp-days">${[0, 1, 2, 3, 4, 5, 6].map((j) => `<button type="button" class="${s.days.includes(jsToPy(j)) ? "on" : ""}" data-j="${j}">${DAY_NAMES[j]}</button>`).join("")}</div>
        <div class="pp-row-end">${schedOf(d) ? `<button class="pp-btn pp-btn-danger pp-btn-sm" data-del>${T("מחק", "Delete")}</button>` : ""}<button class="pp-btn pp-btn-primary pp-btn-sm" data-save>${T("שמור", "Save")}</button></div></div>`);
      f.querySelectorAll("[data-j]").forEach((b) => b.addEventListener("click", () => b.classList.toggle("on")));
      f.querySelector("[data-save]").addEventListener("click", async () => {
        const days = [...f.querySelectorAll("[data-j].on")].map((b) => jsToPy(+b.dataset.j));
        if (!days.length) return toast(T("בחר לפחות יום אחד", "Pick at least one day"), "err");
        try {
          const r = await api("schedule_set", { id: schedOf(d) && schedOf(d).id, ip: d.ip, name: d.name || d.vendor, start: f.querySelector("[data-s]").value, end: f.querySelector("[data-e]").value, days });
          scheds = r.schedules; toast(T("זמן השינה נשמר", "Bedtime saved"), "ok"); load();
        } catch (e) { toast(e.message, "err"); }
      });
      const del = f.querySelector("[data-del]");
      if (del) del.addEventListener("click", async () => { try { scheds = (await api("schedule_delete", { id: schedOf(d).id })).schedules; toast(T("נמחק", "Deleted"), "ok"); load(); } catch (e) { toast(e.message, "err"); } });
      return f;
    }
    // ---- safe search: adult results are filtered by the search engine itself, on this device only
    function safeForm(d) {
      const on = d.safe || [];
      const row = (k, name, sub) => `<label class="pp-switch pp-safe-row"><input type="checkbox" data-k="${k}" ${on.includes(k) ? "checked" : ""}><span></span> <div><b>${name}</b><small class="pp-muted">${sub}</small></div></label>`;
      const f = el(`<div class="pp-sched-form">
        ${row("search", T("חיפוש בטוח", "Safe search"), T("Google, Bing ו-DuckDuckGo מסננים תוצאות למבוגרים, ואי אפשר לכבות את זה מהמכשיר", "Google, Bing and DuckDuckGo filter adult results, and it can't be turned off on the device"))}
        ${row("youtube", T("יוטיוב מוגבל", "Restricted YouTube"), T("מסתיר סרטונים למבוגרים וגם את התגובות", "Hides videos for adults, and the comments too"))}
        <p class="pp-muted pp-small">${T("נכנס לתוקף תוך כמה דקות. לא חל על מנועי חיפוש אחרים, ולא כשהמכשיר ב-VPN או בגלישה סלולרית.", "Takes effect within a few minutes. Doesn't cover other search engines, or a device on a VPN or mobile data.")}</p>
        <div class="pp-row-end"><button class="pp-btn pp-btn-primary pp-btn-sm" data-save>${T("שמור", "Save")}</button></div></div>`);
      f.querySelector("[data-save]").addEventListener("click", async (e) => {
        const kinds = [...f.querySelectorAll("[data-k]:checked")].map((i) => i.dataset.k);
        e.currentTarget.disabled = true;
        try { const r = await api("safe_set", { ip: d.ip, kinds }); if (r.warn) await confirmBox(T("שים לב", "Good to know"), r.warn, T("הבנתי", "Got it"), false, true); toast(kinds.length ? T("נשמר. ייכנס לתוקף תוך כמה דקות", "Saved. Takes effect within a few minutes") : T("חיפוש בטוח כובה", "Safe search off"), "ok"); load(); }
        catch (err) { toast(err.message, "err"); f.querySelector("[data-save]").disabled = false; }
      });
      return f;
    }
    // ---- apps: closed on this device until opened again
    function appsForm(d) {
      const f = el(`<div class="pp-sched-form"><div class="pp-skeleton"></div></div>`);
      api("apps", { ip: d.ip }).then((r) => {
        const day = Date.now() / 1000 - 86400;
        const list = r.apps.map((a, i) => [a, i]).sort((x, y) => (y[0].seen > day) - (x[0].seen > day) || x[1] - y[1]).map((x) => x[0]);
        f.innerHTML = `<p class="pp-muted pp-small">${T("סמן מה לחסום במכשיר הזה. זה נשאר חסום עד שתפתח. נקודה = היה בשימוש ב-24 השעות האחרונות, גם אם רק ברקע.", "Choose what to block on this device. It stays blocked until you open it. A dot means used in the last 24 hours, even if only in the background.")}</p>
          <div class="pp-days pp-cats pp-apps">${list.map((a) => `<button type="button" class="${a.on ? "on" : ""}" aria-pressed="${a.on}" data-app="${esc(a.id)}">${esc(a.name)}${a.seen > day ? `<i class="pp-app-dot" title="${T("היה בשימוש היום", "Used today")}"></i>` : ""}</button>`).join("")}</div>
          <p class="pp-muted pp-small">${T("נכנס לתוקף תוך כמה דקות, ולפעמים רק אחרי שסוגרים את האפליקציה. לא עובד ב-VPN או בגלישה סלולרית. חסימת פייסבוק יכולה לפגוע גם בתמונות באינסטגרם ובכניסה לאתרים עם חשבון פייסבוק.", "Takes effect within a few minutes, sometimes only after the app is closed. Doesn't work on a VPN or mobile data. Blocking Facebook can also affect pictures on Instagram and logging in to sites with a Facebook account.")}</p>
          <div class="pp-row-end"><button class="pp-btn pp-btn-primary pp-btn-sm" data-save>${T("שמור", "Save")}</button></div>`;
        f.querySelectorAll("[data-app]").forEach((b) => b.addEventListener("click", () => b.setAttribute("aria-pressed", b.classList.toggle("on"))));
        f.querySelector("[data-save]").addEventListener("click", async (e) => {
          const btn = e.currentTarget, apps = [...f.querySelectorAll("[data-app].on")].map((b) => b.dataset.app);
          btn.disabled = true;
          try { const s = await api("apps_set", { ip: d.ip, apps }); if (s.warn) await confirmBox(T("שים לב", "Good to know"), s.warn, T("הבנתי", "Got it"), false, true); toast(apps.length ? T("נשמר. ייכנס לתוקף תוך כמה דקות", "Saved. Takes effect within a few minutes") : T("אין אפליקציות חסומות במכשיר", "No apps are blocked on this device"), "ok"); load(); }
          catch (err) { toast(err.message, "err"); btn.disabled = false; }
        });
      }).catch((e) => { f.innerHTML = `<p class="pp-err">${esc(e.message)}</p>`; });
      return f;
    }
    // ---- family time: the internet of the chosen devices is off together
    const pauseBox = c.querySelector(".pp-pause");
    function renderPause() {
      const off = list.filter((d) => d.paused);
      if (off.length) {
        const till = Math.max(...off.map((d) => d.until || 0));
        pauseBox.innerHTML = `<div class="pp-maint-row"><div><b><i class="fa-solid fa-people-roof"></i> ${T("זמן משפחה פעיל", "Family time is on")}</b><span class="pp-muted pp-small">${(off.length === 1 ? T("מכשיר אחד בלי אינטרנט עד", "1 device offline until") : T(`${off.length} מכשירים בלי אינטרנט עד`, `${off.length} devices offline until`))} <span dir="ltr">${new Date(till * 1000).toLocaleTimeString(HE ? "he-IL" : "en-US", { hour: "2-digit", minute: "2-digit" })}</span></span></div><button class="pp-btn pp-btn-primary pp-btn-sm" data-stop>${T("סיים עכשיו", "End now")}</button></div>`;
        pauseBox.querySelector("[data-stop]").addEventListener("click", async (e) => {
          e.currentTarget.disabled = true;
          try { await api("pause_stop", {}); toast(T("כולם חזרו לאינטרנט", "Everyone is back online"), "ok"); } catch (x) { toast(x.message, "err"); }
          load();
        });
        return;
      }
      pauseBox.innerHTML = `<button class="pp-btn pp-btn-ghost pp-btn-sm" data-open aria-expanded="false"><i class="fa-solid fa-people-roof"></i> ${T("זמן משפחה: הפסקת אינטרנט לכמה מכשירים", "Family time: pause several devices")}</button><div></div>`;
      const open = pauseBox.querySelector("[data-open]");
      open.addEventListener("click", () => {
        const box = open.nextElementSibling;
        open.setAttribute("aria-expanded", String(!box.firstChild));
        if (box.firstChild) { box.innerHTML = ""; return; }
        const items = list.filter((d) => !d.blocked).sort((a, b) => b.picked - a.picked);
        const f = el(`<div class="pp-sched-form"><p class="pp-muted pp-small">${T("בחר מי יוצא להפסקה. הבחירה נשמרת לפעם הבאה, והאינטרנט חוזר לבד בסוף.", "Choose who takes a break. Your choice is kept for next time, and the internet comes back by itself.")}</p>
          <div class="pp-days pp-cats pp-apps pp-pause-list">${items.map((d) => `<button type="button" class="${d.picked ? "on" : ""}" aria-pressed="${!!d.picked}" data-ip="${esc(d.ip)}"><i class="fa-solid ${devIcon(d)}"></i> ${esc(d.name || d.vendor || d.ip)}</button>`).join("")}</div>
          <div class="pp-row-end">${[[30, T("30 דק'", "30m")], [60, T("שעה", "1h")], [120, T("שעתיים", "2h")]].map(([m, l]) => `<button class="pp-btn pp-btn-primary pp-btn-sm" data-m="${m}">${l}</button>`).join("")}</div></div>`);
        f.querySelectorAll("[data-ip]").forEach((b) => b.addEventListener("click", () => b.setAttribute("aria-pressed", b.classList.toggle("on"))));
        f.querySelectorAll("[data-m]").forEach((b) => b.addEventListener("click", async () => {
          const ips = [...f.querySelectorAll("[data-ip].on")].map((x) => x.dataset.ip);
          if (!ips.length) return toast(T("בחר לפחות מכשיר אחד", "Pick at least one device"), "err");
          f.querySelectorAll("[data-m]").forEach((x) => { x.disabled = true; });
          try { const r = await api("pause_start", { ips, minutes: +b.dataset.m }); toast(r.failed.length ? T("לא הצליח ב: ", "Failed on: ") + r.failed.join(", ") : (r.cut === 1 ? T("מכשיר אחד בהפסקה", "1 device paused") : T(`${r.cut} מכשירים בהפסקה`, `${r.cut} devices paused`)), r.failed.length ? "err" : "ok"); load(); }
          catch (x) { toast(x.message, "err"); f.querySelectorAll("[data-m]").forEach((y) => { y.disabled = false; }); }
        }));
        box.appendChild(f);
      });
    }
    // ---- homework mode: block social / video / games for a while
    const CATS = [["social", "fa-comments", T("רשתות חברתיות", "Social media")], ["video", "fa-play", T("וידאו", "Video")], ["games", "fa-gamepad", T("משחקים", "Games")]];
    const catText = (cats) => (cats || []).map((c) => (CATS.find((x) => x[0] === c) || [0, 0, c])[2]).join(", ");
    function focusForm(d) {
      const f = el(`<div class="pp-sched-form">
        <p class="pp-muted pp-small">${T("חוסם רק את מה שמסיח את הדעת. כל השאר (חיפוש, אתרי לימוד, וואטסאפ) ממשיך לעבוד.", "Blocks only the distractions. Everything else (search, school sites, messaging) keeps working.")}</p>
        <div class="pp-days pp-cats">${CATS.map(([k, ic, lab]) => `<button type="button" class="on" data-c="${k}"><i class="fa-solid ${ic}"></i> ${lab}</button>`).join("")}</div>
        <div class="pp-row-end">${[[30, T("30 דק'", "30m")], [60, T("שעה", "1h")], [120, T("שעתיים", "2h")]].map(([m, l]) => `<button class="pp-btn pp-btn-primary pp-btn-sm" data-m="${m}">${l}</button>`).join("")}</div></div>`);
      f.querySelectorAll("[data-c]").forEach((b) => b.addEventListener("click", () => b.classList.toggle("on")));
      f.querySelectorAll("[data-m]").forEach((b) => b.addEventListener("click", () => {
        const cats = [...f.querySelectorAll("[data-c].on")].map((x) => x.dataset.c);
        if (!cats.length) return toast(T("בחר לפחות קטגוריה אחת", "Pick at least one category"), "err");
        act({ action: "_focus_start", ip: d.ip, minutes: +b.dataset.m, cats, name: d.name || d.vendor }, T("מצב שיעורים הופעל 📚", "Homework mode on 📚"));
      }));
      return f;
    }
    let scheds = [];
    async function act(a, msg) {
      try {
        if (a.action === "_focus_start") await api("focus_start", a);
        else if (a.action === "_extra") await api("schedule_extra", { ip: a.ip, minutes: a.minutes });
        else if (a.action === "_approve") await api("device_approve", { mac: a.mac });
        else if (a.action === "_focus_stop") await api("focus_stop", a);
        else await api("action", a);
        toast(msg, "ok"); load();
      } catch (err) { toast(err.message, "err"); }
    }
    async function load() {
      try {
        const [dv, sc] = await Promise.all([api("devices"), api("schedules").catch(() => ({ schedules: [] }))]);
        list = dv.devices; scheds = sc.schedules || []; render(); renderPause();
      }
      catch (err) { grid.innerHTML = `<p class="pp-err">${esc(err.message)}</p>`; }
    }
    search.addEventListener("input", render);
    c.querySelector("[data-reload]").addEventListener("click", load);
    load();
  }

  // ------------------------------------------------------------------ health
  function gauge(label, pct, sub, icon) {
    const p = Math.max(0, Math.min(100, Math.round(pct || 0)));
    const cls = p >= 90 ? "pp-bad" : p >= 75 ? "pp-warn" : "pp-good";
    return `<div class="pp-gauge ${cls}"><div class="pp-ring" style="--p:${p}"><span>${p}%</span></div><div><b><i class="fa-solid ${icon}"></i> ${label}</b><span class="pp-muted">${sub}</span></div></div>`;
  }
  // ---- diagnostics & self-repair (shown at the top of the health panel)
  const DIAG_EN = {
    dns: ["DNS resolution works", "DNS server is not answering"], blocking: ["Blocking is active", "Blocking is switched off with no timer"],
    gravity: ["Blocklists are up to date", "Blocklists are out of date"], services: ["All services are running", "Some services are not running"],
    failed_units: ["No failed system units", "Some system units failed"], disk: ["Enough free disk space", "Disk is almost full"],
    time: ["System clock is synchronized", "System clock is not synchronized"], memory: ["Memory is fine", "Memory is under pressure"],
    messages: ["No Pi-hole diagnosis messages", "Pi-hole has diagnosis messages"], reboot: ["", "Updates are waiting for a reboot"],
  };
  const diagLabel = (ch) => ch.label || (DIAG_EN[ch.id] ? DIAG_EN[ch.id][ch.ok ? 0 : 1] : ch.id);
  function diagHtml(af) {
    if (!af) return "";
    const items = af.checks || [];
    const bad = items.filter((x) => !x.ok);
    const fixLabel = { blocking: T("הפעל חסימה", "Enable blocking"), reboot: T("הפעל מחדש", "Reboot") };
    const rows = items.length ? items.map((ch) => `<div class="pp-chk pp-lv-${ch.level}">
        <i class="fa-solid ${ch.ok ? "fa-circle-check" : ch.level === "warn" ? "fa-triangle-exclamation" : "fa-circle-xmark"}"></i>
        <span>${esc(diagLabel(ch))}${ch.fixed ? ` <b class="pp-ok">${T("· תוקן אוטומטית", "· auto-fixed")}</b>` : ""}</span>
        ${!ch.ok && ch.fixable ? `<button class="pp-btn pp-btn-ghost pp-btn-sm" data-fix="${esc(ch.id)}">${fixLabel[ch.id] || T("תקן", "Fix")}</button>` : ""}
      </div>`).join("") : `<p class="pp-muted">${T("האבחון הראשון ירוץ תוך דקה-שתיים.", "The first check runs within a couple of minutes.")}</p>`;
    const logRows = (af.log || []).slice(0, 5).map((l) => `<li><span class="pp-muted pp-small">${ago(l.t)}</span> ${l.ok ? "🔧" : "⚠️"} ${esc(l.msg)}</li>`).join("");
    return `<div class="pp-diag"><div class="pp-diag-head">
        <div><b><i class="fa-solid fa-stethoscope"></i> ${T("אבחון ותיקון עצמי", "Diagnostics & self-repair")}</b>
        <span class="pp-muted pp-small">${af.last_run ? T("נבדק ", "checked ") + ago(af.last_run) : ""} · ${bad.length ? T(bad.length === 1 ? "דבר אחד לטיפול" : `${bad.length} דברים לטיפול`, `${bad.length} issue${bad.length > 1 ? "s" : ""}`) : T("הכל תקין", "all good")}</span></div>
        <div class="pp-row"><label class="pp-switch" title="${T("בדיקה ותיקון אוטומטי כל 10 דקות", "Check and repair every 10 minutes")}"><input type="checkbox" data-af ${af.enabled ? "checked" : ""}><span></span> ${T("תיקון אוטומטי", "Auto-repair")}</label>
        <button class="pp-btn pp-btn-primary pp-btn-sm" data-diag ${af.running ? "disabled" : ""}><i class="fa-solid fa-wand-magic-sparkles"></i> ${T("בדוק ותקן עכשיו", "Check & fix now")}</button></div></div>
      <div class="pp-checks">${rows}</div>
      ${logRows ? `<details class="pp-fixlog"><summary>${T("תיקונים אחרונים", "Recent repairs")}</summary><ul>${logRows}</ul></details>` : ""}</div>`;
  }
  function bindDiag(root, reload) {
    const run = root.querySelector("[data-diag]");
    if (run) run.addEventListener("click", async () => {
      run.disabled = true; run.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> ${T("בודק...", "Checking...")}`;
      try { await api("autofix_run", {}); toast(T("האבחון הסתיים", "Diagnostics finished"), "ok"); } catch (e) { toast(e.message, "err"); }
      reload();
    });
    const sw = root.querySelector("[data-af]");
    if (sw) sw.addEventListener("change", async () => {
      try { await api("autofix_set", { enabled: sw.checked }); toast(sw.checked ? T("תיקון אוטומטי הופעל", "Auto-repair on") : T("תיקון אוטומטי כבוי", "Auto-repair off"), "ok"); }
      catch (e) { sw.checked = !sw.checked; toast(e.message, "err"); }
    });
    root.querySelectorAll("[data-fix]").forEach((b) => b.addEventListener("click", async () => {
      const id = b.dataset.fix;
      if (id === "reboot" && !(await confirmBox(T("להפעיל מחדש את השרת?", "Reboot the server?"), T("האינטרנט בבית ייעצר לכדקה עד שהשרת יעלה.", "Internet stops for about a minute."), T("הפעל מחדש", "Reboot"), true))) return;
      b.disabled = true;
      try { await api("autofix_run", { id }); toast(T("בוצע ✓", "Done ✓"), "ok"); } catch (e) { toast(e.message, "err"); }
      reload();
    }));
  }

  // push notifications to the phone through ntfy (free app, no account)
  async function renderNotify(box) {
    if (!box) return;
    let n;
    try { n = await api("notify"); } catch (e) { box.textContent = e.message; return; }
    box.classList.remove("pp-muted");
    const save = async (body, msg) => {
      try { n = await api("notify_set", { lang: HE ? "he" : "en", ...body }); if (msg) toast(msg, "ok"); draw(); }
      catch (e) { toast(e.message, "err"); }
    };
    function draw() {
      box.innerHTML = `<div class="pp-maint">
        <div class="pp-maint-row"><div><b>${T("שלח התראות לטלפון", "Send notifications to my phone")}</b><span class="pp-muted pp-small">${T("מכשיר חדש ברשת, נפילת אינטרנט, תיקון אוטומטי, עדכונים.", "New device, internet down, self-repairs, updates.")}</span></div>
          <label class="pp-switch"><input type="checkbox" data-n-on ${n.enabled ? "checked" : ""}><span></span></label></div>
        ${n.topic ? `<div class="pp-maint-row pp-notify-setup"><div style="flex:1;min-width:0"><b>${T("חיבור הטלפון (פעם אחת)", "Connect your phone (once)")}</b>
          <ol class="pp-steps pp-small"><li>${T("התקן את האפליקציה החינמית <b>ntfy</b> מ-Google Play או App Store.", "Install the free <b>ntfy</b> app from Google Play or the App Store.")}</li>
          <li>${T("באפליקציה: + (Subscribe) והדבק את שם הערוץ:", "In the app: + (Subscribe) and paste the topic name:")}</li></ol>
          <div class="pp-row"><input class="pp-input" dir="ltr" readonly value="${esc(n.topic)}" data-n-topic><button class="pp-btn pp-btn-ghost pp-btn-sm" data-n-copy><i class="fa-solid fa-copy"></i> ${T("העתק", "Copy")}</button></div>
          <p class="pp-muted pp-small pp-n-note">${T("ההודעות עוברות דרך השרת הציבורי ntfy.sh. שם הערוץ אקראי, אז רק מי שיודע אותו רואה אותן.", "Messages go through the public ntfy.sh server. The topic name is random, so only someone who knows it can read them.")}</p></div></div>` : ""}
        <div class="pp-maint-row"><div style="flex:1"><b>${T("על מה להודיע", "What to tell you about")}</b><div class="pp-n-kinds">${n.all_kinds.map((k) => `<button type="button" class="pp-chip-btn ${n.kinds.includes(k.id) ? "on" : ""}" data-kind="${k.id}" aria-pressed="${n.kinds.includes(k.id)}">${esc(k.label)}</button>`).join("")}</div>
          ${n.kinds.includes("daily") ? `<label class="pp-n-daily">${T("שעת הסיכום היומי", "Daily summary at")} <input type="time" class="pp-input" data-n-daily value="${esc(n.daily_at)}"></label>` : ""}</div></div>
        <div class="pp-row-end"><button class="pp-btn pp-btn-ghost pp-btn-sm" data-n-new><i class="fa-solid fa-rotate"></i> ${T("ערוץ חדש", "New topic")}</button>
          <button class="pp-btn pp-btn-primary pp-btn-sm" data-n-test><i class="fa-solid fa-paper-plane"></i> ${T("שלח הודעת בדיקה", "Send a test")}</button></div></div>`;
      box.querySelector("[data-n-on]").addEventListener("change", (e) => save({ enabled: e.target.checked }, e.target.checked ? T("התראות הופעלו", "Notifications on") : T("התראות כבויות", "Notifications off")));
      const cp = box.querySelector("[data-n-copy]");
      if (cp) cp.addEventListener("click", async () => {
        const inp = box.querySelector("[data-n-topic]");
        try { await navigator.clipboard.writeText(inp.value); } catch (e) { inp.select(); document.execCommand("copy"); }
        toast(T("הועתק", "Copied"), "ok");
      });
      box.querySelectorAll("[data-kind]").forEach((b) => b.addEventListener("click", () => {
        const kinds = n.kinds.includes(b.dataset.kind) ? n.kinds.filter((k) => k !== b.dataset.kind) : [...n.kinds, b.dataset.kind];
        save({ kinds });
      }));
      const dl = box.querySelector("[data-n-daily]");
      if (dl) dl.addEventListener("change", () => save({ daily_at: dl.value }, T("נשמר", "Saved")));
      box.querySelector("[data-n-new]").addEventListener("click", async () => {
        if (n.topic && !(await confirmBox(T("ליצור ערוץ חדש?", "Create a new topic?"), T("הטלפון יפסיק לקבל התראות עד שתירשם לערוץ החדש באפליקציה.", "Your phone stops getting notifications until you subscribe to the new topic in the app."), T("צור", "Create")))) return;
        save({ new_topic: true }, T("נוצר ערוץ חדש", "New topic created"));
      });
      box.querySelector("[data-n-test]").addEventListener("click", async (e) => {
        e.currentTarget.disabled = true;
        try { if (!n.topic) await api("notify_set", { lang: HE ? "he" : "en" }); await api("notify_test", {}); toast(T("נשלחה הודעת בדיקה לטלפון", "Test sent to your phone"), "ok"); }
        catch (err) { toast(err.message, "err"); }
        n = await api("notify"); draw();
      });
    }
    draw();
  }

  // automatic daily backups (Pi-hole Teleporter + Pi-hole Plus settings and fingerprints), one-tap restore
  async function renderBackups(box) {
    if (!box) return;
    let b;
    try { b = await api("backups"); } catch (e) { box.textContent = e.message; return; }
    const why = { daily: T("יומי", "daily"), manual: T("ידני", "manual"), "pre-update": T("לפני עדכון", "before update"), "pre-restore": T("לפני שחזור", "before restore") };
    const list = b.backups.slice(0, 6).map((x) => `<div class="pp-maint-row"><div><b dir="ltr">${new Date(x.time * 1000).toLocaleString(HE ? "he-IL" : "en-GB", { dateStyle: "short", timeStyle: "short" })}</b>
        <span class="pp-muted pp-small">${esc(why[x.reason] || x.reason)} · <span dir="ltr">${fmtBytes(x.size)}</span></span></div>
        <button class="pp-btn pp-btn-ghost pp-btn-sm" data-restore="${esc(x.name)}"><i class="fa-solid fa-clock-rotate-left"></i> ${T("שחזר", "Restore")}</button></div>`).join("");
    box.classList.remove("pp-muted");
    box.innerHTML = `<div class="pp-maint">
      <div class="pp-maint-row"><div><b>${T("גיבוי אוטומטי כל יום", "Automatic daily backup")}</b><span class="pp-muted pp-small">${T("רשימות, קבוצות, מכשירים, הגדרות וטביעות אצבע. נשמרים 14 אחרונים, וגם לפני כל עדכון.", "Lists, groups, devices, settings and fingerprints. Keeps the last 14, plus one before every update.")}</span></div>
        <label class="pp-switch"><input type="checkbox" data-bauto ${b.auto ? "checked" : ""}><span></span></label></div>
      <div class="pp-maint-row"><div><b>${b.backups.length ? T(`${b.backups.length} גיבויים שמורים`, `${b.backups.length} backups saved`) : T("אין גיבויים עדיין", "No backups yet")}</b><span class="pp-muted pp-small" dir="ltr">${esc(b.dir)}</span></div>
        <button class="pp-btn pp-btn-primary pp-btn-sm" data-bnow><i class="fa-solid fa-box-archive"></i> ${T("גבה עכשיו", "Back up now")}</button></div>
      ${list}</div>`;
    box.querySelector("[data-bnow]").addEventListener("click", async (e) => {
      e.currentTarget.disabled = true;
      try { await api("backup_now", {}); toast(T("הגיבוי נשמר ✓", "Backup saved ✓"), "ok"); } catch (err) { toast(err.message, "err"); }
      renderBackups(box);
    });
    box.querySelector("[data-bauto]").addEventListener("change", async (e) => {
      try { await api("backup_set", { auto: e.target.checked }); toast(e.target.checked ? T("גיבוי אוטומטי הופעל", "Auto backup on") : T("גיבוי אוטומטי כבוי", "Auto backup off"), "ok"); }
      catch (err) { e.target.checked = !e.target.checked; toast(err.message, "err"); }
    });
    box.querySelectorAll("[data-restore]").forEach((btn) => btn.addEventListener("click", async () => {
      if (!(await confirmBox(T("לשחזר את הגיבוי?", "Restore this backup?"), T("הגדרות Pi-hole Plus (שמות מכשירים, זמני שינה, AI, טביעות אצבע) יחזרו למצב של הגיבוי. גיבוי של המצב הנוכחי נשמר קודם.", "Pi-hole Plus settings (device names, bedtimes, AI, fingerprints) go back to this backup. The current state is backed up first."), T("שחזר", "Restore")))) return;
      const withPihole = await confirmBox(T("לשחזר גם את Pi-hole?", "Restore Pi-hole too?"), T("גם רשימות החסימה, הקבוצות וההגדרות של Pi-hole יחזרו למצב של הגיבוי.", "Pi-hole's blocklists, groups and settings also go back to this backup."), T("כן, גם Pi-hole", "Yes, Pi-hole too"), true);
      btn.disabled = true;
      try { await api("backup_restore", { name: btn.dataset.restore, pihole: withPihole }); toast(T("שוחזר ✓", "Restored ✓"), "ok"); setTimeout(() => location.reload(), 2500); }
      catch (err) { btn.disabled = false; toast(err.message, "err"); }
    }));
  }

  // ------------------------------------------------------------------ Pi-hole Plus updates
  function plusNotes(u) {
    return u.notes && u.notes.length ? `<ul class="pp-upd-notes">${u.notes.slice(0, 5).map((n) => `<li dir="auto">${esc(n)}</li>`).join("")}</ul>` : "";
  }
  function plusUpdateRow(u) {
    if (!u) return "";
    const st = u.running ? T("מתעדכן עכשיו…", "Updating now…")
      : u.available ? T(`גרסה חדשה של Pi-hole Plus: ${u.latest}`, `New Pi-hole Plus version: ${u.latest}`)
      : u.latest ? T("Pi-hole Plus מעודכן ✓", "Pi-hole Plus is up to date ✓") : T("Pi-hole Plus", "Pi-hole Plus");
    const sub = `${T("מותקנת", "installed")} <span dir="ltr">v${esc(u.current)}</span>${u.checked ? " · " + T("נבדק ", "checked ") + ago(u.checked) : ""}${u.error ? " · " + T("הבדיקה נכשלה", "check failed") : ""}`;
    return `<div class="pp-maint-row pp-plus-upd ${u.available ? "pp-upd-on" : ""}"><div><b>${st}</b><span class="pp-muted pp-small">${sub}</span>${u.available ? plusNotes(u) + (u.container ? `<code dir="ltr" class="pp-cmd">docker compose build --pull --no-cache && docker compose up -d</code>` : "") : ""}</div>
      <div class="pp-row">${u.available && !u.running && !u.container ? `<button class="pp-btn pp-btn-primary pp-btn-sm" data-pu="run" data-ver="${esc(u.latest)}"><i class="fa-solid fa-download"></i> ${T("עדכן", "Update")}</button>` : ""}
      <button class="pp-btn pp-btn-ghost pp-btn-sm" data-pu="check" title="${T("בדוק עכשיו אם יש גרסה חדשה", "Check for a new version now")}"><i class="fa-solid fa-rotate"></i> ${T("בדוק", "Check")}</button></div></div>`;
  }
  // the nightly update: packages, Pi-hole and Pi-hole Plus, and a restart only when it is needed
  function autoUpdateRow(a) {
    if (!a || !a.available) return "";
    const at = (h) => `${String(h).padStart(2, "0")}:${String(a.minute).padStart(2, "0")}`;
    const last = a.running ? T("רץ עכשיו…", "Running now…") : a.last ? `${T("עדכון לילי אחרון", "Last nightly update")}: ${ago(a.last)} ${a.ok ? "✓" : "· " + T("לא הושלם", "did not finish")}` : "";
    return `<div class="pp-maint-row pp-auto-upd"><div><b>${T("עדכון אוטומטי כל לילה", "Automatic update every night")}</b>
        <span class="pp-muted pp-small">${T("מערכת, Pi-hole ו-Pi-hole Plus, עם גיבוי לפני. גרסה חדשה של Pi-hole Plus מותקנת מ-GitHub בלי לשאול, יממה לפחות אחרי שיצאה.", "System, Pi-hole and Pi-hole Plus, with a backup first. A new Pi-hole Plus version is installed from GitHub without asking, at least a day after it came out.")}${last ? "<br>" + last : ""}</span></div>
        <label class="pp-switch"><input type="checkbox" data-au="on" ${a.on ? "checked" : ""} aria-label="${T("עדכון אוטומטי כל לילה", "Automatic update every night")}"><span></span></label>
        ${a.on ? `<div class="pp-auto-more"><label>${T("בשעה", "At")} <select class="pp-input" data-au="hour">${Array.from({ length: 24 }, (_, h) => `<option value="${h}" ${h === a.hour ? "selected" : ""}>${at(h)}</option>`).join("")}</select></label>
          <label class="pp-switch"><input type="checkbox" data-au="reboot" ${a.reboot ? "checked" : ""}><span></span> <small>${T("הפעלה מחדש של השרת כשעדכון דורש (האינטרנט בבית נעצר לדקה-שתיים)", "Restart the server when an update needs it (home internet pauses for a minute or two)")}</small></label></div>` : ""}</div>`;
  }
  function bindAutoUpdate(root, reload) {
    root.querySelectorAll("[data-au]").forEach((i) => i.addEventListener("change", async () => {
      const k = i.dataset.au, v = k === "hour" ? Number(i.value) : i.checked;
      i.disabled = true;
      try { await api("auto_update_set", { [k]: v }); toast(k !== "on" ? T("נשמר ✓", "Saved ✓") : v ? T("עדכון אוטומטי הופעל", "Automatic update on") : T("עדכון אוטומטי כבוי", "Automatic update off"), "ok"); }
      catch (e) { toast(e.message, "err"); }
      reload();
    }));
  }
  function bindPlusUpdate(root, reload) {
    root.querySelectorAll("[data-pu]").forEach((b) => b.addEventListener("click", async () => {
      if (b.dataset.pu === "check") {
        b.disabled = true;
        try { const u = await api("plus_update_check", {}); toast(u.available ? T(`גרסה ${u.latest} זמינה`, `Version ${u.latest} is available`) : T("Pi-hole Plus מעודכן ✓", "Pi-hole Plus is up to date ✓"), "ok"); reload(); }
        catch (e) { toast(e.message, "err"); b.disabled = false; }
        return;
      }
      runPlusUpdate({ latest: b.dataset.ver });
    }));
  }
  async function runPlusUpdate(u) {
    if (!(await confirmBox(T(`לעדכן את Pi-hole Plus ל-${u.latest}?`, `Update Pi-hole Plus to ${u.latest}?`),
      T("לפני העדכון נשמר גיבוי של ההגדרות. הממשק יופעל מחדש לכמה שניות; האינטרנט בבית לא נפגע.", "Your settings are backed up first. The interface restarts for a few seconds; home internet is not affected."),
      T("עדכן עכשיו", "Update now")))) return;
    const o = el(`<div class="pp-overlay pp-open pp-wait"><div class="pp-confirm"><div class="pp-spinner"></div><h4>${T(`מעדכן את Pi-hole Plus ל-${esc(u.latest)}…`, `Updating Pi-hole Plus to ${esc(u.latest)}…`)}</h4><p class="pp-muted" data-s></p></div></div>`);
    document.body.appendChild(o);
    const t0 = Date.now();
    o.querySelector("[data-s]").textContent = T("שומר גיבוי…", "Saving a backup…");
    try { await api("plus_update_run", {}); } catch (e) {
      // the service may restart before it answers; only a refusal that came back as a message stops here
      if (!e.offline) { o.remove(); toast(e.message, "err"); return; }
    }
    const tick = async () => {
      const sec = Math.round((Date.now() - t0) / 1000);
      o.querySelector("[data-s]").textContent = T(`עברו ${sec} שניות`, `${sec} seconds`);
      try {
        const p = await api("ping");
        if (p.version === u.latest) { o.querySelector("h4").textContent = T("עודכן ✓ טוען מחדש…", "Updated ✓ Reloading…"); setTimeout(() => location.reload(), 1200); return; }
      } catch (e) { /* restarting */ }
      if (sec > 300) { o.querySelector("h4").textContent = T("העדכון לוקח יותר מהרגיל. בדוק ב'בריאות השרת'.", "The update is taking longer than usual. Check Server health."); setTimeout(() => o.remove(), 6000); return; }
      setTimeout(tick, 3000);
    };
    setTimeout(tick, 4000);
  }
  async function offerPlusUpdate(hero) {
    let u;
    try { u = await api("plus_update"); } catch (e) { return; }
    if (!u.available || u.running || u.container || store.get("pp_upd_skip_" + u.latest, "")) return;
    const card = el(`<div class="pp-bio-offer pp-upd-offer pp-no-tr"><i class="fa-solid fa-gift"></i>
      <div><b>${T(`גרסה חדשה של Pi-hole Plus זמינה: ${esc(u.latest)}`, `A new Pi-hole Plus version is available: ${esc(u.latest)}`)}</b>
      <span class="pp-muted pp-small">${T("מותקנת", "Installed")} <span dir="ltr">v${esc(u.current)}</span></span>${plusNotes(u)}</div>
      <div class="pp-row"><button class="pp-btn pp-btn-ghost pp-btn-sm" data-skip>${T("אחר כך", "Later")}</button><button class="pp-btn pp-btn-primary pp-btn-sm" data-go><i class="fa-solid fa-download"></i> ${T("עדכן עכשיו", "Update now")}</button></div></div>`);
    hero.parentNode.insertBefore(card, hero);
    card.querySelector("[data-skip]").addEventListener("click", () => { store.set("pp_upd_skip_" + u.latest, "1"); card.remove(); });
    card.querySelector("[data-go]").addEventListener("click", () => runPlusUpdate(u));
  }

  function openHealth() {
    const c = el(`<div class="pp-health pp-no-tr"><div class="pp-skeleton tall"></div><div class="pp-skeleton"></div></div>`);
    const p = openPanel("health", T("בריאות השרת", "Server health"), "fa-heart-pulse", c, { wide: true });
    let poll = 0;
    p._onClose = () => clearTimeout(poll);
    async function load() {
      try {
        const h = await api("health");
        const down = h.services.filter((s) => s.state !== "active");
        const u = h.updates;
        let html = `<div class="pp-health-top"><div><h4>${esc(h.hostname)}</h4><span class="pp-muted">${T("פועל כבר", "Up for")} ${dur(h.uptime)}${h.temp != null ? ` · 🌡️ ${h.temp}°C` : ""}${h.platform ? ` · <bdi>${esc(h.platform.os)}${h.platform.container ? " (Docker)" : ""}</bdi>` : ""}</span></div>
          <span class="pp-status ${down.length ? "pp-st-bad" : "pp-st-good"}">${down.length ? T(`${down.length} שירותים לא פעילים`, `${down.length} services down`) : T("הכל תקין", "All good")}</span></div>
          <div class="pp-gauges">${gauge(T("מעבד", "CPU"), h.cpu.pct, `${T("עומס", "load")} ${h.cpu.load[0]} / ${h.cpu.cores} ${T("ליבות", "cores")}`, "fa-microchip")}
          ${gauge(T("זיכרון", "Memory"), h.ram.pct, `<span dir="ltr">${fmtBytes(h.ram.used)} / ${fmtBytes(h.ram.total)}</span>`, "fa-memory")}
          ${gauge(T("דיסק", "Disk"), h.disk.pct, `<span dir="ltr">${fmtBytes(h.disk.used)} / ${fmtBytes(h.disk.total)}</span>`, "fa-hard-drive")}</div>
          ${diagHtml(h.autofix)}
          <h5>${T("שירותים", "Services")}</h5><div class="pp-services">${h.services.map((s) => `<div class="pp-svc"><span class="pp-dot ${s.state === "active" ? "on" : s.state === "inactive" ? "off" : "bad"}"></span>${esc(s.label)}<span class="pp-muted pp-small">${s.state === "active" ? T("פעיל", "running") : esc(s.state)}</span></div>`).join("")}</div>
          <h5>${T("עדכונים ותחזוקה", "Updates & maintenance")}</h5>
          <div class="pp-maint">
            ${h.platform && !h.platform.pkg ? "" : `<div class="pp-maint-row"><div><b>${u.job.running ? T("מעדכן עכשיו...", "Updating now...") : u.count == null ? T("בודק עדכונים...", "Checking...") : u.count ? T(`${u.count} עדכוני מערכת ממתינים`, `${u.count} updates pending`) : T("המערכת מעודכנת ✓", "System up to date ✓")}</b>
              <span class="pp-muted pp-small">${u.checked ? T("נבדק ", "checked ") + ago(u.checked) : ""}${h.reboot_required ? " · " + T("נדרשת הפעלה מחדש", "reboot required") : ""}</span></div>
              <button class="pp-btn pp-btn-primary pp-btn-sm" data-m="update" ${u.job.running || !(u.count || (h.pihole && h.pihole.update)) ? "disabled" : ""}><i class="fa-solid fa-download"></i> ${T("עדכן עכשיו", "Update now")}</button></div>`}
            ${h.pihole && h.pihole.components.length ? `<div class="pp-maint-row"><div><b>${h.pihole.update ? T("גרסה חדשה של Pi-hole זמינה", "A new Pi-hole version is available") : T("Pi-hole מעודכן ✓", "Pi-hole up to date ✓")}</b>
              <span class="pp-muted pp-small" dir="ltr">${h.pihole.components.map((x) => `${esc(x.name)} ${esc(x.local || "?")}${x.update ? " → " + esc(x.remote) : ""}`).join(" · ")} · Plus v${esc(h.plus_version || "")}</span></div>
              <span class="pp-status pp-st-good" title="${T("אחרי כל עדכון Pi-hole Plus מתקין את עצמו מחדש ובודק שהכל עובד", "After every update Pi-hole Plus re-applies itself and checks everything")}"><i class="fa-solid fa-shield-heart"></i> ${T("שורד עדכונים", "Survives updates")}</span></div>` : ""}
            ${plusUpdateRow(h.plus_update)}
            ${autoUpdateRow(h.auto_update)}
            <div class="pp-maint-row"><div><b>${T("רשימות חסימה", "Blocklists")}</b><span class="pp-muted pp-small">${T("מתעדכנות אוטומטית פעם בשבוע", "auto-updated weekly")}</span></div>
              <button class="pp-btn pp-btn-ghost pp-btn-sm" data-m="gravity"><i class="fa-solid fa-rotate"></i> ${T("עדכן רשימות", "Update lists")}</button></div>
            <div class="pp-maint-row"><div><b>${T("שרת DNS", "DNS server")}</b><span class="pp-muted pp-small">${T("אם אתרים נטענים לאט או לא בכלל", "if sites load slowly")}</span></div>
              <button class="pp-btn pp-btn-ghost pp-btn-sm" data-m="dns"><i class="fa-solid fa-power-off"></i> ${T("הפעל מחדש", "Restart")}</button></div>
            ${h.fail2ban_banned != null ? `<div class="pp-maint-row"><div><b>Fail2Ban</b><span class="pp-muted pp-small">${T("כתובות חסומות כרגע אחרי ניסיונות פריצה", "currently banned IPs")}: ${h.fail2ban_banned}</span></div></div>` : ""}
          </div><pre class="pp-log" ${u.job.running || u.job.finished ? "" : "hidden"}></pre>
          <h5>${T("גיבויים", "Backups")}</h5><div class="pp-backups pp-muted">${T("טוען...", "Loading...")}</div>`;
        c.innerHTML = html;
        bindPlusUpdate(c, load);
        bindAutoUpdate(c, load);
        bindDiag(c, load);
        renderBackups(c.querySelector(".pp-backups"));
        c.querySelectorAll("[data-m]").forEach((b) => b.addEventListener("click", async () => {
          const m = b.dataset.m;
          const conf = { update: [T("לעדכן את המערכת?", "Update system?"), T("זה יכול לקחת כמה דקות. השרת ימשיך לעבוד בזמן העדכון.", "This may take a few minutes.")],
            gravity: [T("לעדכן את רשימות החסימה?", "Update blocklists?"), T("ייקח כדקה.", "Takes about a minute.")], dns: [T("להפעיל מחדש את ה-DNS?", "Restart DNS?"), T("האינטרנט יעצור לשנייה-שתיים.", "Internet pauses for a second.")] }[m];
          if (!(await confirmBox(conf[0], conf[1], T("אישור", "OK")))) return;
          try {
            await api("action", { action: m === "update" ? "system_update" : m === "gravity" ? "update_gravity" : "restart_dns" });
            toast(T("התחיל ✓", "Started ✓"), "ok");
            if (m === "update") load();
          } catch (err) { toast(err.message, "err"); }
        }));
        if (u.job.running || u.job.finished) {
          const lg = await api("update_log");
          const pre = c.querySelector(".pp-log");
          pre.textContent = lg.lines.join("\n") + (lg.job.finished ? "\n\n" + (lg.job.ok ? T("✓ העדכון הסתיים בהצלחה", "✓ Update finished") : T("✗ העדכון נכשל", "✗ Update failed")) : "");
          pre.scrollTop = pre.scrollHeight;
        }
        if (u.job.running) poll = setTimeout(load, 4000);
      } catch (err) { c.innerHTML = `<p class="pp-err">${esc(err.message)}</p>`; }
    }
    load();
  }

  // ------------------------------------------------------------------ YouTube ads
  // sites whose ads are left alone
  function openSites(initial) {
    const c = el(`<div class="pp-settings pp-sites pp-no-tr">
      <p class="pp-small">${T("באתרים שתוסיף כאן לא ייחסם כלום: לא האתר עצמו ולא רשתות הפרסום שהוא משתמש בהן.", "Nothing is blocked on the sites you add here: neither the site itself nor the ad networks it uses.")}</p>
      <form class="pp-row"><input class="pp-input" dir="ltr" placeholder="mako.co.il" autocapitalize="off" autocorrect="off" spellcheck="false" value="${esc(typeof initial === "string" ? initial : "")}" aria-label="${T("כתובת האתר", "Site address")}"><button class="pp-btn pp-btn-primary">${T("הוסף", "Add")}</button></form>
      <label class="pp-maint-row"><div><b>${T("רק בזמן שגולשים באתר", "Only while visiting the site")}</b><span class="pp-muted pp-small">${T("שירותי פרסום כמו של גוגל נפתחים רק למכשיר שנמצא באתר, ונחסמים שוב כדקה אחרי שעזב. בלי זה הפרסומות שלהם יחזרו בכל האתרים, בכל המכשירים.", "Ad services such as Google's open only for the device that is on the site, and are blocked again about a minute after it leaves. Without this their ads come back on every site and every device.")}</span></div>
        <span class="pp-switch"><input type="checkbox" data-mode checked><span></span></span></label>
      <p class="pp-err" data-err hidden></p><div data-list><div class="pp-skeleton tall"></div></div></div>`);
    openPanel("sites", T("אתרים עם פרסומות", "Sites with ads"), "fa-handshake", c);
    const form = c.querySelector("form"), inp = form.querySelector("input"), btn = form.querySelector("button"), err = c.querySelector("[data-err]"), list = c.querySelector("[data-list]");
    let timer = 0;
    const opened = new Set();
    const fail = (m) => { err.textContent = m || ""; err.hidden = !m; };
    async function load() { try { render(await api("sites")); } catch (e) { fail(e.message); } }
    function render(s) {
      clearTimeout(timer);
      if (!c.isConnected) return;
      list.innerHTML = s.sites.length ? "" : `<p class="pp-muted">${T("עוד לא הוספת אתרים.", "No sites yet.")}</p>`;
      for (const x of s.sites) {
        const state = x.open.length ? T(`פתוח עכשיו עבור ${x.open.join(", ")}`, `Open now for ${x.open.join(", ")}`) : x.mode === "always" ? T("פתוח תמיד, לכל המכשירים", "Always open, for all devices") : T("נפתח כשנכנסים לאתר", "Opens when the site is visited");
        const r = el(`<section><div class="pp-maint-row"><div><b dir="ltr">${esc(x.domain)}</b><span class="pp-muted pp-small">${esc(state)}</span></div><button class="pp-btn pp-btn-ghost pp-btn-sm">${T("הסר", "Remove")}</button></div>
          <details ${opened.has(x.domain) ? "open" : ""}><summary class="pp-small">${x.networks.length ? T(`כתובות פרסום ומעקב שהאתר משתמש בהן (${x.networks.length})`, `Ad and tracking addresses the site uses (${x.networks.length})`) : T("לא נמצאו כתובות חסומות שהאתר משתמש בהן", "No blocked addresses found that the site uses")}</summary>
          <p class="pp-muted pp-small">${T("הרשימה מתעדכנת לבד כשגולשים באתר. לחיצה על כתובת מחזירה אותה לחסימה.", "The list updates itself while the site is used. Press an address to block it again.")}</p><div class="pp-cat-row"></div></details></section>`);
        r.querySelector("details").addEventListener("toggle", (e) => { if (e.target.open) opened.add(x.domain); else opened.delete(x.domain); });
        r.querySelector("button").addEventListener("click", async (e) => {
          if (!(await confirmBox(T("לחסום שוב פרסומות באתר?", "Block ads on this site again?"), x.domain, T("הסר", "Remove")))) return;
          e.target.disabled = true;
          try { render(await api("site_remove", { domain: x.domain })); } catch (er) { toast(er.message, "err"); load(); }
        });
        const nets = r.querySelector(".pp-cat-row");
        for (const n of x.networks) {
          const b = el(`<button class="pp-cat-chip pp-chip-btn" dir="ltr" aria-label="${T("חסום שוב את", "Block again:")} ${esc(n)}">${esc(n)} <i class="fa-solid fa-xmark"></i></button>`);
          b.addEventListener("click", async () => { b.disabled = true; try { render(await api("site_remove", { domain: x.domain, network: n })); } catch (er) { toast(er.message, "err"); load(); } });
          nets.appendChild(b);
        }
        list.appendChild(r);
      }
      if (s.sites.length) timer = setTimeout(() => { if (c.isConnected && !document.hidden) load(); else timer = setTimeout(load, 6000); }, 6000);
    }
    form.addEventListener("submit", async (e) => {
      e.preventDefault(); fail("");
      if (!inp.value.trim()) return inp.focus();
      clearTimeout(timer);
      btn.disabled = true; btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> ${T("בודק את האתר…", "Checking the site…")}`;
      try {
        const s = await api("site_add", { site: inp.value.trim(), mode: c.querySelector("[data-mode]").checked ? "visit" : "always" });
        inp.value = ""; render(s);
        toast(T(`${s.added} נוסף. רענן את האתר בדפדפן.`, `${s.added} added. Refresh the site in your browser.`), "ok");
        if (!s.reached) fail(T("לא הצלחתי לקרוא את האתר. הכתובות שלו יתווספו לבד כשתגלוש בו.", "The site could not be read. Its addresses are added by themselves when you visit it."));
      } catch (er) { fail(er.message); load(); }
      btn.disabled = false; btn.textContent = T("הוסף", "Add");
    });
    load();
  }

  // what each group of devices is really protected from
  function openFilters() {
    const c = el(`<div class="pp-settings pp-filters pp-no-tr"><div class="pp-skeleton tall"></div><div class="pp-skeleton tall"></div></div>`);
    openPanel("filters", T("בדיקת חסימה", "Blocking check"), "fa-shield-halved", c);
    let timer = 0;
    async function load() { try { render(await api("filters")); } catch (e) { c.innerHTML = `<p class="pp-err">${esc(e.message)}</p>`; } }
    async function set(p, cat, on, btn) {
      const who = p.default ? T("כל המכשירים הרגילים", "all regular devices") : T(`הקבוצה ${p.names.join(", ")}`, `the group ${p.names.join(", ")}`);
      if (!(await confirmBox(on ? T(`לחסום ${cat.label}?`, `Block ${cat.label.toLowerCase()}?`) : T(`לבטל את החסימה של ${cat.label}?`, `Stop blocking ${cat.label.toLowerCase()}?`),
        on ? T(`יחול על ${who}. אם אין כבר רשימה מתאימה, תורד רשימה ציבורית. אם אתר או אפליקציה יפסיקו לעבוד, אפשר לבטל כאן בלחיצה.`, `Applies to ${who}. A public list is downloaded if there is no suitable one yet. If a site or an app stops working, you can undo it here.`) + (cat.note ? " " + cat.note : "")
          : T(`יחול על ${who}. יוסר רק מה שהמסך הזה הוסיף.`, `Applies to ${who}. Only what this screen added is removed.`), on ? T("חסום", "Block") : T("בטל חסימה", "Stop blocking"), !on))) return;
      btn.disabled = true; btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i>`;
      try { render(await api("filters_set", { group: p.target, cat: cat.id, on })); toast(on ? T("נחסם ✓", "Blocked ✓") : T("החסימה בוטלה", "No longer blocked"), "ok"); }
      catch (e) { toast(e.message, "err"); load(); }
    }
    function render(s) {
      clearTimeout(timer);
      if (!c.isConnected) return;
      c.innerHTML = `<p class="pp-muted pp-small">${T("ב-Pi-hole כל רשימה מגינה רק על הקבוצות ששויכו אליה. כאן רואים מה באמת חסום לכל קבוצת מכשירים.", "In Pi-hole a list protects only the groups it is assigned to. This shows what is really blocked for each group of devices.")}</p>
        ${s.updating ? `<p class="pp-small"><i class="fa-solid fa-spinner fa-spin"></i> ${T("הרשימות מתעדכנות, התוצאות יתעדכנו בעוד רגע…", "The lists are updating, results follow in a moment…")}</p>` : ""}`;
      for (const p of s.profiles) {
        const sec = el(`<section><h5>${p.default ? T("מכשירים רגילים", "Regular devices") : p.names.length ? esc(p.names.join(" + ")) : T("בלי קבוצה", "No group")}</h5>
          <p class="pp-muted pp-small">${p.devices.length ? `${esc(p.devices.slice(0, 5).join(", "))}${p.devices.length > 5 ? T(` ועוד ${p.devices.length - 5}`, ` and ${p.devices.length - 5} more`) : ""}` : T("חל על כל מכשיר חדש", "Applies to every new device")}</p></section>`);
        for (const k of p.cats) {
          const st = k.blocked === k.total ? "good" : k.blocked ? "part" : "open";
          const r = el(`<div class="pp-maint-row"><div><b><i class="fa-solid ${st === "good" ? "fa-circle-check pp-ok" : st === "part" ? "fa-circle-half-stroke pp-warn-txt" : "fa-circle-xmark pp-muted"}"></i> ${esc(k.label)}</b>
            <span class="pp-muted pp-small">${st === "good" ? T("חסום", "Blocked") : st === "part" ? T(`חסום חלקית: ${k.blocked} מתוך ${k.total} כתובות`, `Partly blocked: ${k.blocked} of ${k.total} addresses`) : T("פתוח", "Open")}${k.exception && st !== "good" ? " · " + T("יש כלל שמתיר חלק מהכתובות", "a rule allows some addresses") : ""}</span>${k.sub ? `<span class="pp-muted pp-small">${esc(k.sub)}</span>` : ""}</div></div>`);
          if (p.target != null && (st !== "good" || k.undo)) {
            const on = st !== "good" && !k.undo;
            const b = el(`<button class="pp-btn ${on ? "pp-btn-primary" : "pp-btn-ghost"} pp-btn-sm">${on ? T("חסום", "Block") : T("בטל", "Undo")}</button>`);
            b.addEventListener("click", () => set(p, k, on, b));
            r.appendChild(b);
          }
          sec.appendChild(r);
        }
        c.appendChild(sec);
      }
      if (s.others.length) c.appendChild(el(`<p class="pp-small pp-warn-txt"><i class="fa-solid fa-triangle-exclamation"></i> ${T("הראוטר נותן למכשירים גם שרת DNS אחר", "The router also gives devices another DNS server")} (<bdi>${esc(s.others.join(", "))}</bdi>). ${T("מכשיר שמשתמש בו עוקף את כל החסימות האלה.", "A device that uses it skips all of this blocking.")}</p>`));
      c.appendChild(el(`<p class="pp-muted pp-small">${T("נבדקות כתובות מוכרות מכל סוג. שום חסימה לא תופסת הכול, ו-VPN או DNS פרטי במכשיר עוקפים אותה.", "Well-known addresses of each kind are checked. No blocking catches everything, and a VPN or private DNS on a device skips it.")}</p>`));
      if (s.updating) timer = setTimeout(load, 5000);
    }
    load();
  }

  function openYouTube() {
    const c = el(`<div class="pp-settings pp-youtube pp-no-tr"><div class="pp-skeleton tall"></div></div>`);
    openPanel("youtube", T("יוטיוב בלי פרסומות", "YouTube without ads"), "fa-tv", c);
    let timer = 0;
    const call = async (ep, data) => { try { render(await api(ep, data)); } catch (e) { toast(e.message, "err"); load(); } };
    async function load() { try { render(await api("youtube")); } catch (e) { c.innerHTML = `<p class="pp-err">${esc(e.message)}</p>`; } }
    function render(s) {
      clearTimeout(timer);
      if (!c.isConnected) return;
      const busy = s.job.running, code = c.querySelector("[data-code]") ? c.querySelector("[data-code]").value : "";
      c.innerHTML = `<p class="pp-muted pp-small">${T("יוטיוב שולח את הפרסומות מאותם שרתים של הסרטונים, לכן חסימת DNS לבדה לא מספיקה. כאן יש דרכים אחרות.", "YouTube sends ads from the same servers as the videos, so DNS blocking alone can't stop them. These are other ways.")}</p>
        <section><h5>${T("טלוויזיות וקונסולות", "TVs and consoles")}</h5>
        <p class="pp-small">${T("השרת משתיק פרסומות ולוחץ \"דלג\" ברגע שאפשר, ומדלג על קטעי חסות בסרטונים. פרסומת שאי אפשר לדלג עליה תוצג בלי קול.", "The server mutes ads, presses \"Skip\" as soon as it can, and skips sponsor segments. Ads that can't be skipped play muted.")}</p>
        <div data-tv></div></section>
        <section><h5>${T("מחשבים וטלפונים, בדפדפן", "Computers and phones, in the browser")}</h5>
        <div class="pp-maint-row"><div><b>${s.web.macs.length ? T(`פעיל ב-${s.web.macs.length} מכשירים`, `On for ${s.web.macs.length} device(s)`) : T("כבוי", "Off")}</b><span class="pp-muted pp-small">${T("צריך את תעודת הבית במכשיר, לכן זה מופעל במסך התעודות.", "Needs the home certificate on the device, so it is turned on in the certificates screen.")}</span></div><button class="pp-btn pp-btn-ghost pp-btn-sm" data-certs>${T("למסך התעודות", "Open certificates")}</button></div></section>`;
      c.querySelector("[data-certs]").addEventListener("click", openCerts);
      const tv = c.querySelector("[data-tv]");
      if (!s.installed) {
        tv.appendChild(el(`<div class="pp-maint-row"><div><b>iSponsorBlockTV</b><span class="pp-muted pp-small">${T("תוכנת קוד פתוח חיצונית, תותקן בשרת", "Third-party open-source software, installed on the server")}</span></div><button class="pp-btn pp-btn-primary pp-btn-sm" data-do="youtube_install" ${busy ? "disabled" : ""}>${busy ? T("מתקין…", "Installing…") : T("התקן", "Install")}</button></div>`));
      } else {
        for (const d of s.tvs) {
          const r = el(`<div class="pp-maint-row"><div><b><i class="fa-solid fa-tv"></i> ${esc(d.name)}</b><span class="pp-muted pp-small">${s.active ? T("פעיל", "On") : T("השירות לא פועל", "The service is not running")}</span></div><button class="pp-btn pp-btn-ghost pp-btn-sm">${T("הסר", "Remove")}</button></div>`);
          r.querySelector("button").addEventListener("click", async () => { if (await confirmBox(T("להסיר את הטלוויזיה?", "Remove this TV?"), d.name, T("הסר", "Remove"), true)) call("youtube_remove", { id: d.id }); });
          tv.appendChild(r);
        }
        if (!s.tvs.length) tv.appendChild(el(`<p class="pp-muted">${T("עוד אין טלוויזיות מחוברות.", "No TVs connected yet.")}</p>`));
        tv.appendChild(el(`<div class="pp-row"><button class="pp-btn pp-btn-primary pp-btn-sm" data-do="youtube_scan" ${busy ? "disabled" : ""}><i class="fa-solid fa-magnifying-glass"></i> ${busy && s.job.kind === "scan" ? T("מחפש, כחצי דקה…", "Searching, about half a minute…") : T("חפש טלוויזיות שיוטיוב פתוח בהן", "Find TVs with YouTube open")}</button></div>`));
        const f = el(`<form class="pp-row"><input class="pp-input" data-code inputmode="numeric" maxlength="20" dir="ltr" placeholder="${T("קוד מהטלוויזיה (12 ספרות)", "Code from the TV (12 digits)")}" aria-label="${T("קוד מהטלוויזיה", "Code from the TV")}"><button class="pp-btn pp-btn-ghost pp-btn-sm" ${busy ? "disabled" : ""}>${T("הוסף עם קוד", "Add with code")}</button></form>`);
        f.querySelector("input").value = code;
        f.addEventListener("submit", (e) => { e.preventDefault(); const v = f.querySelector("input").value; f.querySelector("input").value = ""; call("youtube_add", { code: v }); });
        tv.appendChild(f);
        tv.appendChild(el(`<p class="pp-muted pp-small">${T("הקוד נמצא ביוטיוב בטלוויזיה: הגדרות ← קישור באמצעות קוד טלוויזיה.", "The code is in YouTube on the TV: Settings > Link with TV code.")}</p>`));
      }
      if (!busy && (s.job.error || s.job.msg)) tv.appendChild(el(`<p class="${s.job.error ? "pp-err" : "pp-small"}">${esc(s.job.error || s.job.msg)}</p>`));
      c.querySelectorAll("[data-do]").forEach((b) => b.addEventListener("click", () => { b.disabled = true; call(b.dataset.do, {}); }));
      if (busy) timer = setTimeout(load, 2500);
    }
    load();
  }

  // ------------------------------------------------------------------ attack mode
  function openAttack() {
    const c = el(`<div class="pp-settings pp-attack pp-no-tr"><div class="pp-skeleton tall"></div><div class="pp-skeleton tall"></div></div>`);
    const p = openPanel("attack", T("מצב תקיפה", "Attack mode"), "fa-crosshairs", c, { wide: true });
    let timer = 0, acting = false;
    p._onClose = () => clearTimeout(timer);
    const sevLabel = { high: T("גבוה", "High"), medium: T("בינוני", "Medium"), low: T("נמוך", "Low") };
    const kindIcon = { try: "fa-bolt", safe: "fa-circle-check", hit: "fa-triangle-exclamation", info: "fa-circle-info" };
    async function load() {
      try { render(await api("attack_state")); } catch (e) { if (c.isConnected) c.innerHTML = `<p class="pp-err">${esc(e.message)}</p>`; }
    }
    function render(s) {
      clearTimeout(timer);
      if (!c.isConnected) return;
      const busy = s.running || s.busy || acting;
      const prevLog = c.querySelector(".pp-atk-log");
      const atEnd = !prevLog || prevLog.scrollHeight - prevLog.scrollTop - prevLog.clientHeight < 28;
      const agentName = Object.fromEntries(s.agents.map((a) => [a.id, a.name]));
      const statusTxt = s.running ? `<i class="fa-solid fa-spinner fa-spin"></i> ${T("התקיפה פועלת עכשיו…", "Attack in progress…")}`
        : s.started ? `${s.stopped ? T("נעצר", "Stopped") : T("הושלם", "Finished")} · ${ago(s.finished || s.started)}`
        : T("עוד לא הורצה תקיפה.", "No attack has run yet.");
      c.innerHTML = `<div class="pp-atk-top"><div><p class="pp-small">${T(`6 תוקפים מריצים ניסיונות פריצה אמיתיים ולא הרסניים נגד השרת שלך (<bdi dir="ltr">${esc(s.target)}</bdi>), כדי למצוא פרצות לפני שמישהו אחר ימצא.`, `6 attackers run real, non-destructive break-in attempts against your server (<bdi dir="ltr">${esc(s.target)}</bdi>), to find weak spots before anyone else does.`)}</p>
          <span class="pp-muted pp-small">${statusTxt}</span></div>
          ${s.running ? `<button class="pp-btn pp-btn-danger" data-stop><i class="fa-solid fa-stop"></i> ${T("עצור תקיפה", "Stop attack")}</button>`
            : `<button class="pp-btn pp-btn-primary" data-start ${busy ? "disabled" : ""}><i class="fa-solid fa-play"></i> ${s.started ? T("תקוף שוב", "Attack again") : T("התחל תקיפה", "Start attack")}</button>`}</div>
        <div class="pp-atk-agents">${s.agents.map((a) => `<div class="pp-atk-agent pp-atk-${a.state} ${a.hits ? "pp-atk-hit" : ""}">
          <div class="pp-atk-ahead"><i class="fa-solid ${esc(a.icon)}"></i><b>${esc(a.name)}</b>
          ${a.state === "running" ? `<span class="pp-status pp-st-atk"><i class="fa-solid fa-spinner fa-spin"></i> ${T("תוקף", "Running")}</span>`
            : a.state === "done" && a.hits ? `<span class="pp-status pp-st-bad">${a.hits} ${T("נמצאו", "found")}</span>`
            : a.state === "done" ? `<span class="pp-status pp-st-good"><i class="fa-solid fa-check"></i> ${T("עמד", "Held")}</span>`
            : `<span class="pp-status pp-st-idle">${T("ממתין", "Waiting")}</span>`}</div>
          <span class="pp-muted pp-small">${esc(a.what)}</span></div>`).join("")}</div>
        <section><h5>${T("ממצאים", "Findings")}${s.findings.length ? ` <span class="pp-atk-count">${s.findings.length}</span>` : ""}</h5>
          ${s.findings.length ? `<div class="pp-atk-findings">${s.findings.map((f) => `<div class="pp-atk-find pp-sev-${esc(f.sev)}">
            <div class="pp-atk-fhead"><span class="pp-sev">${esc(sevLabel[f.sev] || f.sev)}</span><b>${esc(f.title)}</b><span class="pp-muted pp-small">${esc(agentName[f.agent] || f.agent)}</span></div>
            <p class="pp-small">${isolate(esc(f.why))}</p>
            <div class="pp-atk-ftodo"><span class="pp-muted pp-small">${isolate(esc(f.todo))}</span>
            ${f.fixable ? `<button class="pp-btn pp-btn-primary pp-btn-sm" data-fix="${esc(f.id)}" ${busy ? "disabled" : ""}><i class="fa-solid fa-wrench"></i> ${T("תקן", "Fix")}</button>` : ""}</div></div>`).join("")}</div>`
            : s.finished && !s.stopped && !s.running ? `<div class="pp-verdict pp-good"><i class="fa-solid fa-circle-check"></i><div><b>${T("השרת עמד בכל ההתקפות", "The server held against all attacks")}</b><span>${T("לא נמצאו פרצות פתוחות.", "No open vulnerabilities were found.")}</span></div></div>`
            : `<p class="pp-muted pp-small">${s.running ? T("הסוכנים בודקים עכשיו… ממצאים יופיעו כאן מיד.", "Attackers are probing now… findings appear here right away.") : T("לחץ \"התחל תקיפה\" כדי להריץ את כל הסוכנים.", "Press \"Start attack\" to run all attackers.")}</p>`}</section>
        <section><h5>${T("יומן תקיפה", "Attack log")}</h5>
          ${s.log.length ? `<div class="pp-atk-log">${s.log.map((ln) => `<div class="pp-atk-line pp-ak-${esc(ln.kind)}">
            <i class="fa-solid ${kindIcon[ln.kind] || "fa-circle-info"}"></i>
            <span class="pp-atk-who">${esc(agentName[ln.agent] || ln.agent)}</span>
            <span class="pp-atk-txt">${isolate(esc(ln.text))}</span>
            <time class="pp-muted">${new Date(ln.t * 1000).toLocaleTimeString(HE ? "he-IL" : "en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" })}</time></div>`).join("")}</div>`
            : `<p class="pp-muted pp-small">${T("היומן יופיע כאן בזמן אמת.", "The log appears here in real time.")}</p>`}</section>
        ${s.fixes.length ? `<section><h5>${T("תיקונים שבוצעו", "Applied fixes")}</h5>${s.fixes.map((x) => `<div class="pp-maint-row"><div><b>${esc(x.title)}</b><span class="pp-muted pp-small">${ago(x.t)}</span></div>
          <button class="pp-btn pp-btn-ghost pp-btn-sm" data-undo="${esc(x.id)}" ${busy ? "disabled" : ""}><i class="fa-solid fa-rotate-left"></i> ${T("בטל תיקון", "Undo")}</button></div>`).join("")}</section>` : ""}`;
      const logEl = c.querySelector(".pp-atk-log");
      if (logEl && (atEnd || s.running)) logEl.scrollTop = logEl.scrollHeight;
      const startBtn = c.querySelector("[data-start]");
      if (startBtn) startBtn.addEventListener("click", async () => {
        acting = true; startBtn.disabled = true;
        try { render(await api("attack_start", {})); } catch (e) { toast(e.message, "err"); } finally { acting = false; }
      });
      const stopBtn = c.querySelector("[data-stop]");
      if (stopBtn) stopBtn.addEventListener("click", async () => {
        stopBtn.disabled = true;
        try { render(await api("attack_stop", {})); toast(T("עוצר את התקיפה…", "Stopping the attack…"), "info"); } catch (e) { toast(e.message, "err"); }
      });
      c.querySelectorAll("[data-fix]").forEach((b) => b.addEventListener("click", async () => {
        const f = s.findings.find((x) => x.id === b.dataset.fix);
        if (!f || !(await confirmBox(T("לתקן את הממצא?", "Fix this finding?"), f.todo + "\n\n" + T("לאחר התיקון הסוכן יתקוף שוב כדי לוודא שהפרצה נסגרה. תמיד אפשר לבטל.", "After fixing, the attacker runs again to verify it is closed. You can undo this later."), T("תקן עכשיו", "Fix now")))) return;
        acting = true; b.disabled = true; b.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> ${T("מתקן…", "Fixing…")}`;
        try {
          const r = await api("attack_fix", { id: f.id });
          acting = false; render(r);
          toast(r.verified ? T("תוקן ואומת בתקיפה חוזרת ✓", "Fixed and verified by re-attack ✓") : T("התיקון בוצע ✓", "Fix applied ✓"), "ok");
        } catch (e) { acting = false; toast(e.message, "err"); load(); }
      }));
      c.querySelectorAll("[data-undo]").forEach((b) => b.addEventListener("click", async () => {
        if (!(await confirmBox(T("לבטל את התיקון?", "Undo this fix?"), T("ההגדרה הקודמת תוחזר, והסוכן יבדוק שוב.", "The previous setting is restored and the attacker checks again."), T("בטל תיקון", "Undo"), true))) return;
        acting = true; b.disabled = true; b.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i>`;
        try {
          const r = await api("attack_undo", { id: b.dataset.undo });
          acting = false; render(r);
          toast(T("התיקון בוטל", "Fix undone"), "ok");
        } catch (e) { acting = false; toast(e.message, "err"); load(); }
      }));
      if (s.running || s.busy) timer = setTimeout(load, 1200);
    }
    load();
  }

  // ------------------------------------------------------------------ certificates: block page + YouTube in the browser
  function openCerts() {
    const c = el(`<div class="pp-settings pp-certs pp-no-tr"><div class="pp-skeleton tall"></div></div>`);
    openPanel("certs", T("תעודות ומסך חסימה", "Certificates & block page"), "fa-certificate", c);
    let timer = 0, waiting = false, devs = null, last = null;
    const call = async (ep, data) => { try { render(await api(ep, data)); } catch (e) { toast(e.message, "err"); load(); } };
    async function load() {
      try { render(await api("certs")); } catch (e) {
        if (!c.isConnected) return;
        if (waiting) { timer = setTimeout(load, 3000); return; } // Pi-hole's web server restarts while this is turned on or off
        c.innerHTML = `<p class="pp-err">${esc(e.message)}</p>`;
      }
    }
    const does = `<ul class="pp-cert-list pp-small">
      <li><b>${T("מסך חסימה", "Block page")}</b>: ${T("אתר חסום מציג דף ברור עם הסיבה ועם כפתור לבקשת גישה, במקום שגיאה.", "a blocked site shows a clear page with the reason and a button to ask for access, instead of an error.")}</li>
      <li><b>${T("יוטיוב בלי פרסומות בדפדפן", "YouTube without ads in the browser")}</b>: ${T("מופעל לכל מכשיר בנפרד.", "switched on per device.")}</li></ul>`;
    function render(s) {
      clearTimeout(timer);
      if (!c.isConnected) return;
      last = s; waiting = s.job.running;
      const busy = s.job.running;
      const result = !busy && (s.job.error || s.job.msg) ? `<p class="${s.job.error ? "pp-err" : "pp-small"}" role="status">${esc(s.job.error || s.job.msg)}</p>` : "";
      if (busy) {
        c.innerHTML = `<p role="status"><i class="fa-solid fa-spinner fa-spin"></i> ${s.job.kind === "stop" ? T("מכבה ומחזיר את ההגדרות הקודמות…", "Turning off and restoring the previous settings…") : T("מפעיל. זה לוקח עד כמה דקות, והממשק יתנתק לרגע.", "Turning on. This can take a few minutes and the interface disconnects for a moment.")}</p>`;
        timer = setTimeout(load, 3000);
        return;
      }
      if (!s.on) {
        c.innerHTML = `<p>${T("השרת יוצר תעודה משלו. מכשיר שמתקין אותה מקבל:", "The server makes its own certificate. A device that installs it gets:")}</p>${does}
          <p class="pp-muted pp-small">${T("ההפעלה מעבירה את ממשק Pi-hole אל מאחורי הרכיב הזה (אותה כתובת) ומשנה את מצב החסימה ל-IP. אם חסר Node.js הוא יותקן. כיבוי מחזיר את ההגדרות.", "Turning it on puts Pi-hole's interface behind this component (same address) and sets the blocking mode to IP. Node.js is installed if missing. Turning it off restores the settings.")}</p>
          <div class="pp-row"><button class="pp-btn pp-btn-primary" data-on>${T("הפעל", "Turn on")}</button></div>${result}`;
        c.querySelector("[data-on]").addEventListener("click", async () => {
          if (await confirmBox(T("להפעיל?", "Turn it on?"), T("ה-DNS והממשק יופעלו מחדש, והאינטרנט בבית עלול להיעצר לכמה שניות.", "DNS and the interface restart, and the internet at home may pause for some seconds."), T("הפעל", "Turn on"))) call("certs_start", {});
        });
        return;
      }
      const day = (t) => new Date(t * 1000).toLocaleDateString(HE ? "he-IL" : "en-GB");
      c.innerHTML = `${result}${s.warn ? `<div class="pp-maint-row"><div><b class="pp-warn-txt"><i class="fa-solid fa-triangle-exclamation"></i> ${esc(s.warn)}</b></div><button class="pp-btn pp-btn-primary pp-btn-sm" data-fix>${T("הפעל מחדש", "Restart")}</button></div>` : ""}
        <section><h5>${T("מה התעודה נותנת", "What the certificate does")}</h5>${does}</section>
        <section><h5>${T("התקנה במכשיר", "Install on a device")}</h5>
        <p class="pp-small">${T("פתח את הכתובת הזאת במכשיר עצמו (באייפון ובאייפד: ב-Safari). הדף מסביר כל שלב ובודק אם ההתקנה הצליחה.", "Open this address on the device itself (on iPhone and iPad: in Safari). The page explains each step and checks that it worked.")}</p>
        <div class="pp-maint-row"><span class="pp-cert-link">${esc(s.url)}</span><span class="pp-row" style="margin:0"><button class="pp-btn pp-btn-ghost pp-btn-sm" data-copy>${T("העתק", "Copy")}</button><a class="pp-btn pp-btn-primary pp-btn-sm" href="${esc(s.url)}" target="_blank" rel="noopener">${T("פתח במכשיר הזה", "Open on this device")}</a></span></div>
        ${s.name_url ? `<p class="pp-small pp-muted">${T("או בכתובת הקצרה", "Or the short address")} <b dir="ltr">${esc(s.name_url)}</b>${s.tailscale ? T(", שעובדת גם דרך Tailscale", ", which also works over Tailscale") : ""}. ${T("במחשב Windows הדף נותן סקריפט שמתקין את התעודה ומתקן DNS חיצוני.", "On Windows the page offers a script that installs the certificate and fixes an outside DNS.")}</p>` : ""}</section>
        <section><h5>${T("מכשירים", "Devices")}</h5>
        <p class="pp-small">${T("המתג מסיר פרסומות מיוטיוב בדפדפן של המכשיר, לא באפליקציה. הסרטון מתחיל לפעמים אחרי המתנה של כמה שניות. כשהוא פעיל, השרת רואה את דפי יוטיוב של המכשיר, כולל ההתחברות לחשבון, ולא שומר אותם. הפעל רק במכשירים שלך או של מי שהסכים.", "The switch removes YouTube ads in the device's browser, not in the app. Videos sometimes start after a wait of some seconds. While on, the server sees the device's YouTube pages, including the account login, and doesn't store them. Turn it on only for your devices or with the owner's consent.")}</p>
        <div data-devs><div class="pp-skeleton"></div></div></section>
        <section><h5>${T("פרטי התעודה", "Certificate details")}</h5>${s.roots.map((r) => `<div class="pp-maint-row"><div><b dir="auto">${esc(r.name)}</b><span class="pp-muted pp-small">${r.for ? esc(r.for) + " · " : ""}${T("בתוקף עד", "Valid until")} ${day(r.until)}<br><span dir="ltr">${esc(r.fingerprint)}</span></span></div></div>`).join("")}
        ${s.roots.some((r) => r.until * 1000 < Date.now() + 15 * 365 * 86400e3) ? `<div class="pp-row"><button class="pp-btn pp-btn-ghost pp-btn-sm" data-renew>${T("הארך תוקף ל-20 שנה", "Extend to 20 years")}</button></div><p class="pp-muted pp-small">${T("מכשירים שכבר התקינו ימשיכו לעבוד עד התאריך הקודם. כדי לקבל בהם את התוקף החדש צריך להתקין שוב.", "Devices that already installed it keep working until the previous date. To get the new date on them, install it again.")}</p>` : ""}
        <p class="pp-muted pp-small">${T("התעודה והמפתח נוצרו בשרת הזה, רק לבית הזה. המפתח נשאר בשרת. מי ששולט בשרת יכול להתחזות לאתרים במכשירים שהתקינו את התעודה, לכן שמור על השרת ועל הגיבויים שלו.", "The certificate and its key were made on this server, only for this home. The key stays on the server. Whoever controls the server can impersonate sites on devices that installed the certificate, so keep the server and its backups safe.")}</p></section>
        <section data-page></section>
        <section><h5>${T("הגדרות", "Settings")}</h5>
        <div class="pp-maint-row"><div><b>${T("שפת מסך החסימה", "Block page language")}</b></div><select class="pp-input" data-lang style="width:auto" aria-label="${T("שפת מסך החסימה", "Block page language")}"><option value="auto">${T("לפי הדפדפן", "Follow the browser")}</option><option value="he">עברית</option><option value="en">English</option></select></div>
        <div class="pp-maint-row"><div><b>${T("כיבוי", "Turn off")}</b><span class="pp-muted pp-small">${T("אתרים יישארו חסומים, בלי מסך חסימה ובלי יוטיוב נקי בדפדפן.", "Sites stay blocked, without the block page and without ad-free YouTube in the browser.")}</span></div><button class="pp-btn pp-btn-ghost pp-btn-sm" data-off>${T("כבה", "Turn off")}</button></div></section>`;
      const fix = c.querySelector("[data-fix]"); if (fix) fix.addEventListener("click", () => call("certs_start", {}));
      c.querySelector("[data-copy]").addEventListener("click", async () => {
        try { await navigator.clipboard.writeText(s.url); toast(T("הועתק", "Copied"), "ok"); }
        catch (e) { const r = document.createRange(); r.selectNodeContents(c.querySelector(".pp-cert-link")); const g = getSelection(); g.removeAllRanges(); g.addRange(r); toast(T("הכתובת סומנה, העתק אותה", "The address is selected, copy it"), "info"); }
      });
      const renew = c.querySelector("[data-renew]"); if (renew) renew.addEventListener("click", () => { renew.disabled = true; call("certs_renew", {}); });
      const sel = c.querySelector("[data-lang]"); sel.value = s.lang; sel.addEventListener("change", () => call("certs_lang", { lang: sel.value }));
      c.querySelector("[data-off]").addEventListener("click", async () => {
        if (await confirmBox(T("לכבות את מסך החסימה?", "Turn off the block page?"), T("ה-DNS והממשק יופעלו מחדש. יוטיוב בלי פרסומות בדפדפן יכבה בכל המכשירים. הסרת התעודה עצמה נעשית בכל מכשיר.", "DNS and the interface restart. Ad-free YouTube in the browser turns off on all devices. The certificate itself is removed on each device."), T("כבה", "Turn off"), true)) call("certs_stop", {});
      });
      drawPage(c.querySelector("[data-page]"), s.page);
      drawDevices(c.querySelector("[data-devs]"));
    }
    // the text of a page file: UTF-8, or the old Hebrew encoding when it isn't
    async function pageText(file) {
      const buf = await file.arrayBuffer(), b = new Uint8Array(buf);
      if (b[0] === 0xff && b[1] === 0xfe) return new TextDecoder("utf-16le").decode(buf);
      try { return new TextDecoder("utf-8", { fatal: true }).decode(buf); } catch (e) { return new TextDecoder("windows-1255").decode(buf); }
    }
    function drawPage(box, p) {
      const d = p.draft, shown = d || p.live;
      const info = (x) => `<bdi>${esc(x.name)}</bdi> · ${fmtBytes(x.size)}`;
      box.innerHTML = `<h5>${T("עיצוב דף החסימה", "Block page design")}</h5>
        <div class="pp-maint-row"><div><b>${p.live ? T("דף מותאם", "Custom page") : T("הדף הרגיל", "The built-in page")}</b><span class="pp-muted pp-small">${p.live ? info(p.live) : T("אפשר להחליף אותו בקובץ HTML משלך", "You can replace it with an HTML file of your own")}</span></div>
          <span class="pp-row" style="margin:0"><label class="pp-btn ${d ? "pp-btn-ghost" : "pp-btn-primary"} pp-btn-sm pp-file"><input type="file" accept=".html,.htm,text/html" data-file>${T("העלה HTML", "Upload HTML")}</label>${p.live ? `<button class="pp-btn pp-btn-ghost pp-btn-sm" data-default>${T("חזור לרגיל", "Use built-in")}</button>` : ""}</span></div>
        ${d ? "" : `<div class="pp-maint-row"><div><b>${T("עיצוב מוכן: חור שחור", "Ready design: Black hole")}</b><span class="pp-muted pp-small">${T("שם האתר נשאב לתוך חור שחור. בעברית ובאנגלית, לטלפון ולמחשב", "The site's name is pulled into a black hole. In Hebrew and English, for phones and computers")}</span></div><button class="pp-btn pp-btn-ghost pp-btn-sm" data-ready>${T("הצג", "Preview")}</button></div>`}
        ${d ? `<p class="pp-small"><b>${T("תצוגה מקדימה, עוד לא פעיל:", "Preview, not in use yet:")}</b> ${info(d)}</p>` : ""}
        ${shown && shown.missing.length ? `<p class="pp-small pp-warn-txt"><i class="fa-solid fa-triangle-exclamation"></i> ${T("הדף מפנה לקבצים שלא הועלו, והם לא יופיעו:", "The page refers to files that were not uploaded and will not show:")} <bdi>${esc(shown.missing.join(", "))}</bdi>. ${T("שלב אותם בתוך ה-HTML, או השתמש בכתובת מלאה.", "Put them inside the HTML, or use a full address.")}</p>` : ""}
        <iframe class="pp-page-view" title="${T("תצוגה מקדימה של דף החסימה", "Preview of the block page")}" sandbox="allow-scripts" loading="lazy" src="/__pp/preview?${d ? "draft=1&" : ""}lang=${HE ? "he" : "en"}&t=${shown ? shown.at : 0}${p.ask ? "a" : ""}"></iframe>
        <div class="pp-row">${d ? `<button class="pp-btn pp-btn-primary" data-use>${T("הפעל את הדף הזה", "Use this page")}</button><button class="pp-btn pp-btn-ghost" data-drop>${T("בטל", "Cancel")}</button>` : ""}<a class="pp-btn pp-btn-ghost pp-btn-sm" href="/__pp/preview?${d ? "draft=1&" : ""}lang=${HE ? "he" : "en"}" target="_blank" rel="noopener">${T("פתח בגודל מלא", "Open full size")}</a></div>
        ${shown && !shown.has_ask ? `<div class="pp-maint-row"><div><b>${T("הוסף כפתור לבקשת גישה", "Add a button to ask for access")}</b><span class="pp-muted pp-small">${T("בדף שלך אין כפתור כזה", "Your page has no such button")}</span></div><label class="pp-switch"><input type="checkbox" data-ask ${p.ask ? "checked" : ""} aria-label="${T("הוסף כפתור לבקשת גישה", "Add a button to ask for access")}"><span></span></label></div>` : ""}
        <details class="pp-page-help"><summary class="pp-small">${T("איך בונים דף כזה", "How to make such a page")}</summary>
          <p class="pp-small">${T("קובץ HTML אחד, עד 3MB, כולל העיצוב והתמונות. אלה מתמלאים לבד:", "One HTML file, up to 3 MB, with its styles and pictures inside. These are filled in for you:")}</p>
          <ul class="pp-small"><li><code dir="ltr">{{domain}}</code> ${T("שם האתר שנחסם", "the blocked site")}</li><li><code dir="ltr">data-pp="reason"</code> ${T("סיבת החסימה", "why it is blocked")}</li><li><code dir="ltr">data-pp="request"</code> ${T("כפתור שמבקש ממך לפתוח את האתר", "a button that asks you to open the site")}</li><li><code dir="ltr">data-pp="back"</code> ${T("כפתור חזרה", "a back button")}</li></ul>
          <p class="pp-small"><a href="${WEBHOME}plus/block-template.html" download="block-page.html">${T("הורד דף לדוגמה", "Download an example page")}</a></p>
          <p class="pp-muted pp-small">${T("העלה רק דף שאתה סומך עליו: קוד שיש בו רץ בכל מכשיר שמגיע לאתר חסום.", "Upload only a page you trust: any code in it runs on every device that reaches a blocked site.")}</p></details>`;
      const set = async (data, msg) => { try { const r = await api("blockpage_set", data); if (last) last.page = r.page; drawPage(box, r.page); if (msg) toast(msg, "ok"); } catch (e) { toast(e.message, "err"); } };
      box.querySelector("[data-file]").addEventListener("change", async (e) => {
        const f = e.target.files[0]; e.target.value = "";
        if (!f) return;
        if (f.size > 3 * 1048576) return toast(T("הקובץ גדול מ-3MB. הקטן את התמונות שבתוכו.", "The file is larger than 3 MB. Make the pictures in it smaller."), "err");
        try { await put(f.name, await pageText(f)); }
        catch (er) { toast(er.message, "err"); }
      });
      const put = async (name, html) => { const r = await apiOnce("blockpage_upload", { name, html }, true); if (last) last.page = r.page; drawPage(box, r.page); box.scrollIntoView({ block: "start", behavior: "smooth" }); };
      const on = (q, fn) => { const b = box.querySelector(q); if (b) b.addEventListener(q === "[data-ask]" ? "change" : "click", fn); };
      on("[data-ready]", async (e) => {
        const b = e.currentTarget; b.disabled = true;
        try { const r = await fetch(`${WEBHOME}plus/block-black-hole.html`); if (!r.ok) throw new Error(T("העיצוב לא נטען, נסה שוב", "The design did not load, try again")); await put("black-hole.html", await r.text()); }
        catch (er) { b.disabled = false; toast(er.message, "err"); }
      });
      on("[data-use]", () => set({ do: "use" }, T("הדף פעיל", "The page is in use")));
      on("[data-drop]", () => set({ do: "drop" }));
      on("[data-ask]", (e) => set({ do: "ask", on: e.target.checked }));
      on("[data-default]", async () => { if (await confirmBox(T("לחזור לדף הרגיל?", "Go back to the built-in page?"), T("הדף המותאם יימחק מהשרת.", "The custom page is deleted from the server."), T("חזור לרגיל", "Use built-in"), true)) set({ do: "default" }); });
    }
    function certState(d) {
      if (!d) return ["", "fa-circle-question", T("עוד לא נבדק", "Not checked yet")];
      if (d.ok) return ["ok", "fa-circle-check", T("התעודה מאושרת", "Certificate trusted") + " · " + ago(d.checked)];
      if (d.downloaded) return ["warn", "fa-download", T("הורדה, עוד לא אושרה", "Downloaded, not trusted yet") + " · " + ago(d.downloaded)];
      return ["warn", "fa-circle-xmark", T("לא מותקנת", "Not installed") + " · " + ago(d.checked)];
    }
    async function drawDevices(box) {
      try { devs = devs || (await api("devices")).devices; } catch (e) { box.innerHTML = `<p class="pp-err">${esc(e.message)}</p>`; return; }
      const s = last, mac = (d) => String(d.mac || "").toLowerCase(), rank = (d) => (s.youtube.includes(mac(d)) ? 2 : 0) + (s.devices[mac(d)] ? 1 : 0);
      // TVs, consoles and gadgets can't install a certificate (still listed if something is known about them)
      const list = devs.filter((d) => /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac(d)) && (rank(d) || /mobile|phone|tablet|laptop|desktop|computer|question|circle/.test(devIcon(d)))).sort((a, b) => rank(b) - rank(a));
      box.innerHTML = list.length ? "" : `<p class="pp-muted">${T("לא נמצאו מכשירים.", "No devices found.")}</p>`;
      for (const d of list) {
        const on = s.youtube.includes(mac(d)), info = s.devices[mac(d)], [cls, icon, text] = certState(info);
        const name = d.name || (info && info.os) || d.vendor || d.ip;
        const r = el(`<div class="pp-maint-row pp-cert-dev"><div><b><i class="fa-solid ${devIcon(d)}"></i> ${esc(name)}</b><span class="pp-muted pp-small" dir="ltr">${esc(d.ip)}</span><br><span class="pp-cert-state ${cls}"><i class="fa-solid ${icon}"></i> ${esc(text)}</span></div><label class="pp-switch"><input type="checkbox" ${on ? "checked" : ""} aria-label="${esc(T("יוטיוב בלי פרסומות", "YouTube without ads") + ": " + name)}"><span></span> <small>${T("יוטיוב נקי", "Ad-free YouTube")}</small></label></div>`);
        r.querySelector("input").addEventListener("change", async (e) => {
          const want = e.target.checked;
          if (want && !(info && info.ok) && !(await confirmBox(T("התעודה לא אושרה במכשיר הזה", "This device doesn't trust the certificate yet"), `${name}. ${T("בלי התעודה יוטיוב לא ייפתח בו בכלל. עדיף להתקין אותה קודם.", "Without the certificate YouTube won't open on it at all. Better install it first.")}`, T("הפעל בכל זאת", "Turn on anyway"), true))) { e.target.checked = false; return; }
          try { s.youtube = (await api("youtube_web_set", { mac: d.mac, on: want })).web.macs; toast(want ? T("הופעל. ייכנס לתוקף תוך כמה דקות. סגור ופתח מחדש את הדפדפן במכשיר.", "On. Takes effect within a few minutes. Close and reopen the browser on the device.") : T("כובה", "Off"), "ok"); }
          catch (err) { e.target.checked = !want; toast(err.message, "err"); }
        });
        box.appendChild(r);
      }
    }
    load();
  }

  // ------------------------------------------------------------------ settings
  function openSettings() {
    const c = el(`<div class="pp-settings pp-no-tr">
      <section><h5>${T("תצוגה", "Display")}</h5>
        <div class="pp-maint-row"><div><b>${T("שפה", "Language")}</b></div><div class="pp-seg" data-seg="lang"><button data-v="he">עברית</button><button data-v="en">English</button></div></div>
        <div class="pp-maint-row"><div><b>${T("ערכת צבעים", "Theme")}</b></div><div class="pp-seg" data-seg="theme"><button data-v="dark">${T("כהה", "Dark")}</button><button data-v="light">${T("בהיר", "Light")}</button></div></div>
      </section>
      <section><h5>${T("אבטחה", "Security")}</h5><div class="pp-secure pp-muted">${T("טוען...", "Loading...")}</div></section>
      <section><h5>${T("עוזר AI", "AI assistant")}</h5><div class="pp-ai-status pp-muted">${T("טוען...", "Loading...")}</div></section>
      <section><h5>${T("כניסה עם זיהוי פנים / טביעת אצבע", "Face ID / fingerprint login")}</h5><div class="pp-bio-set pp-muted">${T("טוען...", "Loading...")}</div></section>
      <section><h5>${T("התראות לטלפון", "Phone notifications")}</h5><div class="pp-notify pp-muted">${T("טוען...", "Loading...")}</div></section>
      <section><h5>${T("אודות", "About")}</h5><p class="pp-muted pp-small">${T("Pi-hole Plus מוסיף ל-Pi-hole תרגום לעברית, עיצוב חדש, עוזר AI, ניהול מכשירים ובריאות שרת. הוא מתקין את עצמו מחדש אוטומטית אחרי עדכוני Pi-hole.", "Pi-hole Plus adds Hebrew, a new design, an AI assistant, device control and server health to Pi-hole, and re-applies itself after Pi-hole updates.")}</p></section>
    </div>`);
    openPanel("settings", T("הגדרות Pi-hole Plus", "Pi-hole Plus settings"), "fa-sliders", c);
    const segs = { lang: store.get("pp_lang", "he"), theme: store.get("pp_theme", "dark") };
    c.querySelectorAll("[data-seg]").forEach((s) => {
      const k = s.dataset.seg;
      s.querySelectorAll("button").forEach((b) => {
        b.classList.toggle("on", b.dataset.v === segs[k]);
        b.addEventListener("click", () => {
          if (k === "lang") { if (b.dataset.v !== segs.lang) { store.set("pp_lang", b.dataset.v); location.reload(); } return; }
          if (b.dataset.v !== store.get("pp_theme", "dark")) toggleTheme();
          s.querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b));
        });
      });
    });
    const st = c.querySelector(".pp-ai-status");
    async function showAI() {
      try {
        const cfg = await api("ai_config");
        const modeOpts = [`<option value="auto">${T("אוטומטי: עובר לספק הבא אם אחד נכשל (מומלץ)", "Auto: fall back to the next provider (recommended)")}</option>`]
          .concat(cfg.order.filter((k) => cfg.providers[k].ready).map((k) => `<option value="${k}">${T("רק ", "Only ")}${esc(cfg.providers[k].name)}</option>`));
        st.innerHTML = `<label class="pp-mode">${T("איזה ספק להפעיל", "Which provider to use")}<select class="pp-input" data-mode>${modeOpts.join("")}</select></label>
          <div class="pp-provs"></div>
          <p class="pp-muted pp-small">${T("ספקים ללא מפתח עובדים מיד, בלי הרשמה, אבל הם איטיים ומוגבלים יותר. מפתח חינמי (למשל Gemini או Groq) נותן תשובות טובות ומהירות יותר.", "Keyless providers work right away but are slower and limited. A free key (Gemini, Groq) gives better answers.")}</p>`;
        const ms = st.querySelector("[data-mode]");
        ms.value = cfg.mode;
        ms.addEventListener("change", async () => { try { await api("ai_config_set", { mode: ms.value }); toast(T("נשמר", "Saved"), "ok"); } catch (e) { toast(e.message, "err"); } });
        const list = st.querySelector(".pp-provs");
        for (const k of cfg.order) {
          const pr = cfg.providers[k];
          const status = pr.keyless ? `<span class="pp-status pp-st-good">${T("ללא מפתח", "No key")}</span>`
            : pr.ready ? `<span class="pp-status pp-st-good">${T("מחובר", "Connected")} <span dir="ltr">${esc(pr.key_hint)}</span></span>`
            : `<span class="pp-status pp-st-idle">${T("לא מחובר", "Not set")}</span>`;
          const row = el(`<div class="pp-prov"><div class="pp-prov-head"><b>${esc(pr.name)}</b>${status}
            ${cfg.last === k ? `<span class="pp-muted pp-small">${T("ענה אחרון", "last used")}</span>` : ""}</div>
            <div class="pp-row">
              ${pr.ready ? `<button class="pp-btn pp-btn-ghost pp-btn-sm" data-a="test">${T("בדיקה", "Test")}</button>` : ""}
              <button class="pp-btn ${pr.ready ? "pp-btn-ghost" : "pp-btn-primary"} pp-btn-sm" data-a="edit">${pr.keyless ? T("מודל", "Model") : pr.ready ? T("ערוך", "Edit") : T("חבר", "Connect")}</button>
              ${pr.has_key || (k === "custom" && pr.ready) ? `<button class="pp-btn pp-btn-danger pp-btn-sm" data-a="remove">${T("הסר", "Remove")}</button>` : ""}
            </div><div class="pp-prov-edit"></div></div>`);
          const t = row.querySelector('[data-a="test"]');
          if (t) t.addEventListener("click", async () => { t.disabled = true; try { const r = await api("ai_test", { provider: k }); toast(`✓ ${r.provider}: ${r.reply}`, "ok"); } catch (e) { toast(e.message, "err"); } finally { t.disabled = false; } });
          row.querySelector('[data-a="edit"]').addEventListener("click", () => { const ed = row.querySelector(".pp-prov-edit"); if (ed.firstChild) { ed.innerHTML = ""; return; } ed.appendChild(keySetup(showAI, k)); });
          const rm = row.querySelector('[data-a="remove"]');
          if (rm) rm.addEventListener("click", async () => { if (await confirmBox(T("להסיר את המפתח?", "Remove key?"), pr.name, T("הסר", "Remove"), true)) { await api("ai_config_set", { provider: k, remove_key: true }); showAI(); } });
          list.appendChild(row);
        }
      } catch (e) { st.innerHTML = `<p class="pp-err">${esc(e.message)}</p>`; }
    }
    showAI();
    renderSecurity(c.querySelector(".pp-secure"));
    showBio(c.querySelector(".pp-bio-set"));
    renderNotify(c.querySelector(".pp-notify"));
  }

  // Pi-hole's own list of open logins, asked with this browser's login (the service has no right to see it)
  async function sessionsApi(path, method) {
    const r = await fetch((document.body.dataset.apiurl || "/api") + "/auth/" + path, { method: method || "GET", credentials: "same-origin", headers: { "X-CSRF-TOKEN": csrf() || "" } });
    if (!r.ok) throw new Error(T("Pi-hole לא ענה על הבקשה", "Pi-hole did not answer the request") + ` (${r.status})`);
    return r.status === 204 ? {} : r.json();
  }
  const browserName = (ua) => {
    const f = (l) => (l.find(([k]) => (ua || "").includes(k)) || [0, ""])[1];
    return [f([["Edg", "Edge"], ["OPR/", "Opera"], ["SamsungBrowser", "Samsung Internet"], ["Firefox", "Firefox"], ["FxiOS", "Firefox"], ["CriOS", "Chrome"], ["Chrome", "Chrome"], ["Safari", "Safari"]]),
      f([["iPhone", "iPhone"], ["iPad", "iPad"], ["Android", "Android"], ["Windows", "Windows"], ["Macintosh", "Mac"], ["Linux", "Linux"]])].filter(Boolean).join(", ");
  };
  async function renderSecurity(box) {
    let s, open = [], err = "";
    try { s = await api("security_state"); } catch (e) { box.innerHTML = `<p class="pp-err">${esc(e.message)}</p>`; return; }
    try { open = ((await sessionsApi("sessions")).sessions || []).filter((x) => x.valid !== false && !x.cli); } catch (e) { err = e.message; }
    const nameOf = (ip) => (s.logins.find((l) => l.ip === ip && l.name) || {}).name || "";
    const addr = (x) => (x.x_forwarded_for || x.remote_addr || "").split(",").pop().trim().replace("::ffff:", "");
    const others = open.filter((x) => !x.current_session);
    box.classList.remove("pp-muted");
    box.innerHTML = `<div class="pp-maint-row"><div><b>${T("אישור מכשירים חדשים", "Approve new devices")}</b><span class="pp-muted pp-small">${T("מכשיר שלא היה כאן קודם לא יקבל אינטרנט עד שתאשר אותו ב\"מכשירים בבית\". טלפון עם \"כתובת Wi-Fi פרטית\" שמתחלפת ייחשב חדש בכל החלפה.", "A device that was never here gets no internet until you approve it in Home devices. A phone whose \"private Wi-Fi address\" rotates counts as new after each change.")}${s.waiting ? `<br><b>${T(`${s.waiting} ממתינים לאישור`, `${s.waiting} waiting`)}</b>` : ""}</span></div>
        <label class="pp-switch"><input type="checkbox" data-appr ${s.approve_devices ? "checked" : ""} aria-label="${T("אישור מכשירים חדשים", "Approve new devices")}"><span></span></label></div>
      <p class="pp-small"><b>${T("מחוברים לממשק עכשיו", "Logged in now")}</b></p>
      ${err ? `<p class="pp-err">${esc(err)}</p>` : open.map((x) => `<div class="pp-maint-row"><div><b>${esc(nameOf(addr(x)) || browserName(x.user_agent) || T("לא ידוע", "Unknown"))}${x.current_session ? ` <span class="pp-new-badge">${T("אתה", "You")}</span>` : ""}</b><span class="pp-muted pp-small"><bdi dir="ltr">${esc(addr(x))}</bdi> · ${esc(browserName(x.user_agent))} · ${T("נכנס", "logged in")} ${ago(x.login_at)}</span></div>
        ${x.current_session ? "" : `<button class="pp-btn pp-btn-ghost pp-btn-sm" data-out="${esc(x.id)}">${T("נתק", "Log out")}</button>`}</div>`).join("") || `<p class="pp-muted pp-small">${T("אין כניסות פתוחות. אם לא מוגדרת סיסמה, כל מי שברשת יכול להיכנס.", "No open logins. If no password is set, anyone on the network can get in.")}</p>`}
      ${others.length > 1 ? `<div class="pp-row-end"><button class="pp-btn pp-btn-danger pp-btn-sm" data-outall>${T("נתק את כל האחרים", "Log out all others")}</button></div>` : ""}
      ${s.logins.length ? `<details class="pp-small"><summary>${T("מאילו מכשירים נכנסו", "Devices that used the interface")}</summary>${s.logins.map((l) => `<div class="pp-login-row"><span>${esc(l.name || l.browser)}</span><span class="pp-muted"><bdi dir="ltr">${esc(l.ip)}</bdi> · ${esc(l.browser)} · ${ago(l.last)}</span></div>`).join("")}</details>` : ""}`;
    box.querySelector("[data-appr]").addEventListener("change", async (e) => {
      const on = e.target.checked;
      try { await api("approve_devices_set", { on }); toast(on ? T("מכשירים חדשים ימתינו לאישור", "New devices will wait for approval") : T("כבוי. מכשירים שהמתינו שוחררו", "Off. Waiting devices were let in"), "ok"); } catch (x) { toast(x.message, "err"); }
      renderSecurity(box);
    });
    const out = async (ids) => {
      try { for (const i of ids) await sessionsApi("session/" + i, "DELETE"); toast(T("נותק ✓", "Logged out ✓"), "ok"); } catch (x) { toast(x.message, "err"); }
      renderSecurity(box);
    };
    box.querySelectorAll("[data-out]").forEach((b) => b.addEventListener("click", () => out([b.dataset.out])));
    const all = box.querySelector("[data-outall]");
    if (all) all.addEventListener("click", () => out(others.map((x) => x.id)));
  }

  async function showBio(box) {
    let st;
    try { st = await api("wa_status", { rp: location.hostname }); } catch (e) { box.innerHTML = `<p class="pp-err">${esc(e.message)}</p>`; return; }
    const toggle = async (on) => { try { await api("wa_enable", { on }); showBio(box); } catch (e) { toast(e.message, "err"); } };
    if (st.enabled === false) {
      box.innerHTML = `<div class="pp-maint-row"><div><b>${T("כבוי", "Off")}</b><span class="pp-muted pp-small">${T("נכנסים רק עם סיסמה.", "Login is by password only.")}</span></div><button class="pp-btn pp-btn-ghost pp-btn-sm" data-on>${T("הפעל", "Turn on")}</button></div>`;
      box.querySelector("[data-on]").addEventListener("click", () => toggle(true));
      return;
    }
    const keys = st.keys.filter((k) => k.rp === location.hostname);
    const list = keys.map((k) => `<div class="pp-maint-row"><div><b><i class="fa-solid fa-fingerprint"></i> ${esc(k.name)}</b><span class="pp-muted pp-small">${T("נוסף", "added")} ${ago(k.created)}${k.last_used ? " · " + T("כניסה אחרונה", "last login") + " " + ago(k.last_used) : ""}</span></div><button class="pp-btn pp-btn-danger pp-btn-sm" data-del="${esc(k.id)}">${T("הסר", "Remove")}</button></div>`).join("");
    if (!st.available) { box.innerHTML = `<p>${T("חסרה בשרת ספריית ההצפנה python3-cryptography.", "The server is missing python3-cryptography.")}</p>`; return; }
    if (waSupported()) {
      box.innerHTML = `<p class="pp-small">${T("נכנסים בלי סיסמה: הטלפון מאמת אותך עם זיהוי פנים או טביעת אצבע. הסיסמה לא נשמרת בשום מקום.", "Log in without a password: your phone verifies you with Face ID or a fingerprint. No password is stored anywhere.")}</p>${list}
        <div class="pp-row"><input class="pp-input" data-n maxlength="40" value="${esc(defaultDeviceName())}" aria-label="${T("שם המכשיר", "Device name")}"><button class="pp-btn pp-btn-primary" data-add><i class="fa-solid fa-fingerprint"></i> ${T("הוסף את המכשיר הזה", "Add this device")}</button></div>`;
      box.querySelector("[data-add]").addEventListener("click", async (e) => {
        e.target.disabled = true;
        if (await waRegister(box.querySelector("[data-n]").value)) showBio(box);
        else e.target.disabled = false;
      });
    } else {
      const h = st.https || {};
      let steps;
      if (h.configured) steps = `<p>${T("HTTPS מוגדר. פתח את הממשק בכתובת המאובטחת ומשם הוסף את הטלפון:", "HTTPS is set up. Open the interface at the secure address and add your phone there:")}</p><p><a href="https://${esc(h.configured)}/admin/" dir="ltr">https://${esc(h.configured)}/admin/</a></p>`;
      else if (!h.tailscale) steps = `<p>${T("הדרך הפשוטה: להתקין Tailscale (חינם) על השרת ועל הטלפון, ואז לחזור לכאן.", "The simple way: install Tailscale (free) on the server and the phone, then come back here.")}</p>`;
      else if (!h.logged_in) steps = `<ol class="pp-steps"><li>${T("Tailscale מותקן בשרת אבל לא מחובר. התחבר:", "Tailscale is installed on the server but logged out. Log in:")} ${h.login_url ? `<a href="${esc(h.login_url)}" target="_blank" rel="noopener" dir="ltr">${T("קישור התחברות", "login link")}</a>` : `<code dir="ltr">sudo tailscale up</code>`}</li><li>${T("בלוח הבקרה של Tailscale, בדף DNS: הפעל MagicDNS ו-HTTPS Certificates", "In the Tailscale admin console, DNS page: enable MagicDNS and HTTPS Certificates")}</li><li>${T("חזור לכאן ולחץ \"הפעל HTTPS\"", "Come back here and press \"Enable HTTPS\"")}</li></ol>`;
      else if (!h.cert_ready) steps = `<ol class="pp-steps"><li>${T("בלוח הבקרה של Tailscale, בדף DNS: הפעל MagicDNS ו-HTTPS Certificates", "In the Tailscale admin console, DNS page: enable MagicDNS and HTTPS Certificates")}</li><li>${T("חזור לכאן ולחץ \"הפעל HTTPS\"", "Come back here and press \"Enable HTTPS\"")}</li></ol>`;
      else steps = `<p>${T("הכל מוכן. לחץ כדי להפעיל HTTPS עם תעודה אמיתית:", "Everything is ready. Press to enable HTTPS with a real certificate:")} <b dir="ltr">${esc(h.dns_name)}</b></p>`;
      box.innerHTML = `<p class="pp-small">${T("הטלפון מאפשר כניסה ביומטרית רק בכתובת מאובטחת (HTTPS עם תעודה אמיתית ושם, לא כתובת IP). זו דרישת אבטחה של הדפדפנים.", "Phones allow biometric login only on a secure address (HTTPS with a real certificate and a name, not an IP). This is a browser security rule.")}</p>${steps}
        ${h.tailscale && !h.configured ? `<div class="pp-row-end"><button class="pp-btn pp-btn-ghost pp-btn-sm" data-recheck>${T("בדוק שוב", "Check again")}</button><button class="pp-btn pp-btn-primary pp-btn-sm" data-https ${h.cert_ready ? "" : "disabled"}>${T("הפעל HTTPS", "Enable HTTPS")}</button></div>` : ""}${list}`;
      const rc = box.querySelector("[data-recheck]"); if (rc) rc.addEventListener("click", () => showBio(box));
      const hb = box.querySelector("[data-https]");
      if (hb) hb.addEventListener("click", async () => {
        hb.disabled = true;
        try { const r = await api("https_setup", {}); toast(T("HTTPS הופעל. עובר לכתובת המאובטחת…", "HTTPS enabled. Moving to the secure address…"), "ok"); setTimeout(() => { location.href = r.url; }, 4000); }
        catch (e) { hb.disabled = false; toast(e.message, "err"); }
      });
    }
    const off = el(`<div class="pp-row-end"><button class="pp-btn pp-btn-ghost pp-btn-sm">${T("כבה כניסה עם טביעת אצבע", "Turn off fingerprint login")}</button></div>`);
    off.firstElementChild.addEventListener("click", () => toggle(false));
    box.appendChild(off);
    box.querySelectorAll("[data-del]").forEach((b) => b.addEventListener("click", async () => {
      if (!(await confirmBox(T("להסיר את המכשיר מכניסה ביומטרית?", "Remove this device from biometric login?"), "", T("הסר", "Remove"), true))) return;
      await api("wa_delete", { id: b.dataset.del }); showBio(box);
    }));
  }
  function defaultDeviceName() {
    const ua = navigator.userAgent;
    if (/iPhone/.test(ua)) return "iPhone";
    if (/iPad/.test(ua)) return "iPad";
    if (/Android/.test(ua)) return (ua.match(/Android[^;]*;\s*([^;)]+)/) || [0, "Android"])[1].trim().slice(0, 30);
    if (/Mac/.test(ua)) return "Mac";
    if (/Windows/.test(ua)) return "Windows";
    return T("הטלפון שלי", "My phone");
  }

  // ------------------------------------------------------------------ boot
  function boot() {
    upgradeHttps();
    injectSidebar();
    injectNavbar();
    injectFab();
    injectHero();
    pollEvents(true);
    setInterval(() => { if (!document.hidden) pollEvents(false); }, 60000);
    const m = location.hash.match(/^#pp-(\w+)$/);
    if (m) { const t = TOOLS.find((x) => x.id === m[1]); if (t) t.open(); }
    // #pp-check=example.com (link from a block page or a notification) opens "Why is it blocked?" for that site
    const c = location.hash.match(/^#pp-check=([a-z0-9.-]{1,253})$/i);
    if (c) openCheck(c[1]);
  }
  boot();
  window.PiholePlus = { openAI, openCheck, openVirusTotal, openDevices, openHealth, openAttack, openSettings, openPalette, openFilters, openSites, openYouTube, openCerts, openPower: () => openPower($('#pp-nav [data-act="power"]')), openBell: () => openBell($('#pp-nav [data-act="bell"]')) };
})();
