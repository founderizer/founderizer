/* Founderizer Artifact Kit runtime (design sections 3, 5.2, and 17).
 * Dependency-free browser kit for artifacts running inside the closed box.
 * - Exposes window.FleetPage and window.fleet.
 * - Talks to the app through the closed box's message bridge:
 *     Mac / iPhone: window.webkit.messageHandlers.fleet (or .door)
 *     PC:           window.chrome.webview.postMessage
 *     Tests:        in-memory mock fallback (or custom bridge via setBridge)
 * - Every DOM helper renders text via textContent / createTextNode only.
 */
(function (global) {
  "use strict";

  var SVG_NS = "http://www.w3.org/2000/svg";

  // Checked three-colour palette for data series on the dark surface (README section 17).
  var COLORS = Object.freeze(["#2e9cc7", "#d55181", "#a39300"]);

  var reducedMotionOverride = null;
  var look = {
    get still() {
      if (reducedMotionOverride !== null) return reducedMotionOverride;
      try {
        return !!(global.matchMedia && global.matchMedia("(prefers-reduced-motion: reduce)").matches);
      } catch (_e) {
        return false;
      }
    },
    set still(v) {
      reducedMotionOverride = Boolean(v);
    }
  };

  // ---- Change listeners (live updates from the box's wait loop; also { list } when the kit re-reads a list after a
  // write refusal whose outcome is uncertain) ----
  var changeListeners = new Set();

  function emitChange(payload) {
    var copy = Array.from(changeListeners);
    for (var i = 0; i < copy.length; i++) {
      try {
        copy[i](payload);
      } catch (_err) {
        // Isolate listener failures so other subscribers still update.
      }
    }
  }

  function onChange(fn) {
    if (typeof fn !== "function") {
      throw new TypeError("onChange requires a callback function");
    }
    changeListeners.add(fn);
    return function unsubscribe() {
      changeListeners.delete(fn);
    };
  }

  if (global && typeof global.addEventListener === "function") {
    global.addEventListener("fleet:change", function (ev) {
      emitChange(ev && ev.detail !== undefined ? ev.detail : {});
    });
  }

  // ---- PC WebView2 async reply multiplexing ----
  var webviewSeq = 0;
  var webviewPending = new Map();
  var webviewListening = false;

  function ensureWebviewListener(wv) {
    if (webviewListening || !wv || typeof wv.addEventListener !== "function") return;
    webviewListening = true;
    wv.addEventListener("message", function (ev) {
      var msg = ev ? ev.data : null;
      if (typeof msg === "string") {
        try {
          msg = JSON.parse(msg);
        } catch (_e) {
          return;
        }
      }
      if (!msg || typeof msg !== "object") return;
      if (msg.event === "change" || msg.type === "change") {
        emitChange(msg.payload !== undefined ? msg.payload : msg);
        return;
      }
      if (msg.id != null && webviewPending.has(msg.id)) {
        var entry = webviewPending.get(msg.id);
        webviewPending.delete(msg.id);
        if (msg.error) {
          entry.reject(new Error(String(msg.error)));
        } else {
          entry.resolve(msg.result !== undefined ? msg.result : msg);
        }
      }
    });
  }

  // ---- Clean in-memory mock fallback for unit tests / standalone preview ----
  function makeMockState() {
    return {
      reader: { name: "Owner", role: "owner" },
      lists: new Map(),
      revs: new Map(),
      seq: 0,
      links: []
    };
  }

  var mockState = makeMockState();

  function cloneVal(v) {
    if (v === undefined) return undefined;
    return JSON.parse(JSON.stringify(v));
  }

  function mockEnsureList(name) {
    if (!mockState.lists.has(name)) {
      mockState.lists.set(name, new Map());
      mockState.revs.set(name, 0);
    }
    return mockState.lists.get(name);
  }

  function mockCall(call, args) {
    args = args || {};
    if (call === "who") {
      return Promise.resolve(cloneVal(mockState.reader));
    }
    if (call === "link") {
      mockState.links.push(String(args.address || ""));
      return Promise.resolve({ ok: true, address: String(args.address || "") });
    }
    if (call === "rows") {
      if (args.list != null) {
        var m = mockState.lists.get(String(args.list));
        var arr = m ? Array.from(m.values()).map(cloneVal) : [];
        return Promise.resolve(arr);
      }
      var all = {};
      mockState.lists.forEach(function (map, lname) {
        all[lname] = Array.from(map.values()).map(cloneVal);
      });
      return Promise.resolve(all);
    }
    if (call === "set" || call === "put" || call === "add" || call === "remove" || call === "strike") {
      var lname = String(args.list || "");
      if (!lname) return Promise.reject(new Error("list name is required"));
      var rowsMap = mockEnsureList(lname);
      var listRev = (mockState.revs.get(lname) || 0) + 1;
      var op = args.op || (call === "set" ? "put" : call);
      var key = args.key != null && args.key !== "" ? String(args.key) : null;
      var existing = key !== null ? rowsMap.get(key) : undefined;
      if (args.revision != null) {
        var curRev = existing ? existing.revision : 0;
        if (curRev !== args.revision) {
          return Promise.reject(new Error("Revision conflict on " + lname + "/" + key));
        }
      }
      if (op === "add") {
        key = key || ("r" + (++mockState.seq));
        var added = {
          key: key,
          value: cloneVal(args.value),
          by: mockState.reader.role || "owner",
          updated: Date.now() / 1000,
          revision: listRev,
          struck: false
        };
        rowsMap.set(key, added);
        mockState.revs.set(lname, listRev);
        emitChange({ list: lname, key: key, op: "add", revision: listRev });
        return Promise.resolve({ ok: true, list: lname, key: key, op: "add", revision: listRev, row: cloneVal(added) });
      }
      if (op === "put") {
        if (!key) return Promise.reject(new Error("key is required"));
        var putRow = {
          key: key,
          value: cloneVal(args.value),
          by: mockState.reader.role || "owner",
          updated: Date.now() / 1000,
          revision: listRev,
          struck: false
        };
        rowsMap.set(key, putRow);
        mockState.revs.set(lname, listRev);
        emitChange({ list: lname, key: key, op: "put", revision: listRev });
        return Promise.resolve({ ok: true, list: lname, key: key, op: "put", revision: listRev, row: cloneVal(putRow) });
      }
      if (op === "remove") {
        if (!key || !existing) return Promise.reject(new Error("row does not exist"));
        rowsMap.delete(key);
        mockState.revs.set(lname, listRev);
        emitChange({ list: lname, key: key, op: "remove", revision: listRev });
        return Promise.resolve({ ok: true, list: lname, key: key, op: "remove", revision: listRev });
      }
      if (op === "strike") {
        if (!key || !existing) return Promise.reject(new Error("row does not exist"));
        existing.struck = true;
        existing.revision = listRev;
        existing.updated = Date.now() / 1000;
        mockState.revs.set(lname, listRev);
        emitChange({ list: lname, key: key, op: "strike", revision: listRev });
        return Promise.resolve({ ok: true, list: lname, key: key, op: "strike", revision: listRev });
      }
    }
    return Promise.reject(new Error("unknown door call: " + String(call)));
  }

  // ---- Bridge dispatcher ----
  var customBridge = null;

  function setBridge(fn) {
    if (fn !== null && typeof fn !== "function") {
      throw new TypeError("setBridge expects a function or null");
    }
    customBridge = fn;
  }

  function resetMock(seed) {
    mockState = makeMockState();
    if (seed && typeof seed === "object") {
      if (seed.reader) mockState.reader = cloneVal(seed.reader);
      if (seed.lists && typeof seed.lists === "object") {
        var names = Object.keys(seed.lists);
        for (var i = 0; i < names.length; i++) {
          var ln = names[i];
          var items = seed.lists[ln] || [];
          var map = mockEnsureList(ln);
          var maxRev = 0;
          for (var j = 0; j < items.length; j++) {
            var r = cloneVal(items[j]);
            if (r && r.key != null) {
              map.set(String(r.key), r);
              if (typeof r.revision === "number" && r.revision > maxRev) maxRev = r.revision;
            }
          }
          mockState.revs.set(ln, maxRev);
        }
      }
    }
  }

  function getWebKitHandler() {
    var wk = global.webkit && global.webkit.messageHandlers;
    if (!wk) return null;
    if (wk.fleet && typeof wk.fleet.postMessage === "function") return wk.fleet;
    if (wk.door && typeof wk.door.postMessage === "function") return wk.door;
    return null;
  }

  function getWebView2() {
    var wv = global.chrome && global.chrome.webview;
    if (wv && typeof wv.postMessage === "function") return wv;
    return null;
  }

  function callDoor(call, args) {
    var cleanArgs = args && typeof args === "object" ? args : {};
    if (customBridge) {
      return Promise.resolve().then(function () {
        return customBridge(call, cleanArgs);
      });
    }
    var wk = getWebKitHandler();
    if (wk) {
      return Promise.resolve().then(function () {
        // Strict { call, args } shape required by PageBoxBridge.
        return wk.postMessage({ call: String(call), args: cleanArgs });
      });
    }
    var wv = getWebView2();
    if (wv) {
      ensureWebviewListener(wv);
      var id = ++webviewSeq;
      return new Promise(function (resolve, reject) {
        webviewPending.set(id, { resolve: resolve, reject: reject });
        try {
          wv.postMessage({ id: id, call: String(call), args: cleanArgs });
        } catch (err) {
          webviewPending.delete(id);
          reject(err);
        }
      });
    }
    return mockCall(call, cleanArgs);
  }

  function extractRevision(opts) {
    if (typeof opts === "number") return opts;
    if (opts && typeof opts === "object" && opts.revision !== undefined && opts.revision !== null) {
      return opts.revision;
    }
    return undefined;
  }

  // ---- Door calls (design 5.2 & 16) ----
  function who() {
    return callDoor("who", {});
  }

  function rows(listName) {
    if (listName == null || listName === "") {
      return callDoor("rows", {});
    }
    return callDoor("rows", { list: String(listName) }).then(function (res) {
      if (Array.isArray(res)) return res;
      if (res && res.lists && Array.isArray(res.lists[listName])) return res.lists[listName];
      if (res && Array.isArray(res.rows)) return res.rows;
      return [];
    });
  }

  // After "conflict", "no answer", or "hub" (a write whose outcome is uncertain may still have landed),
  // notify all onChange listeners (including list watchers) with { list } before re-throwing.
  function rereadIfUncertain(p, listName) {
    return p.catch(function (err) {
      var msg = String(err && err.message ? err.message : err || "").toLowerCase();
      if (msg.indexOf("conflict") !== -1 || msg.indexOf("no answer") !== -1 || msg.indexOf("refused: hub") !== -1) {
        emitChange({ list: listName });
      }
      throw err;
    });
  }

  function set(listName, key, value, opts) {
    var args = { list: String(listName), op: "put", key: String(key), value: value };
    var rev = extractRevision(opts);
    if (rev !== undefined) args.revision = rev;
    return rereadIfUncertain(callDoor("set", args), args.list);
  }

  function add(listName, value) {
    var name = String(listName);
    return rereadIfUncertain(callDoor("add", { list: name, op: "add", value: value }), name);
  }

  function remove(listName, key, opts) {
    var args = { list: String(listName), op: "remove", key: String(key) };
    var rev = extractRevision(opts);
    if (rev !== undefined) args.revision = rev;
    return rereadIfUncertain(callDoor("remove", args), args.list);
  }

  function strike(listName, key, opts) {
    var args = { list: String(listName), op: "strike", key: String(key) };
    var rev = extractRevision(opts);
    if (rev !== undefined) args.revision = rev;
    return rereadIfUncertain(callDoor("strike", args), args.list);
  }

  function openLink(url) {
    var raw = String(url == null ? "" : url).trim();
    var parsed;
    try {
      parsed = new URL(raw);
    } catch (_e) {
      return Promise.reject(new Error("openLink requires an http or https URL"));
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return Promise.reject(new Error("openLink only permits http and https URLs"));
    }
    return callDoor("link", { address: parsed.href });
  }

  function list(name) {
    var listName = String(name);
    return {
      rows: function () {
        return rows(listName);
      },
      watch: function (fn) {
        if (typeof fn !== "function") throw new TypeError("watch requires a callback");
        var active = true;
        function pull() {
          rows(listName).then(function (data) {
            if (active) fn(data);
          }, function () {});
        }
        pull();
        var off = onChange(function (ev) {
          if (!active) return;
          if (!ev || !ev.list || ev.list === listName) pull();
        });
        return function stop() {
          active = false;
          off();
        };
      },
      set: function (key, value, opts) { return set(listName, key, value, opts); },
      put: function (key, value, opts) { return set(listName, key, value, opts); },
      add: function (value) { return add(listName, value); },
      remove: function (key, opts) { return remove(listName, key, opts); },
      strike: function (key, opts) { return strike(listName, key, opts); }
    };
  }

  // ---- Safe DOM helpers (textContent / createTextNode only) ----
  function text(node, str) {
    if (!node) return node;
    node.textContent = str == null ? "" : String(str);
    return node;
  }

  function clear(node) {
    if (!node) return node;
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
    return node;
  }

  function isSafeHref(val) {
    var s = String(val || "").trim();
    if (s === "" || s.charAt(0) === "#") return true;
    try {
      var u = new URL(s);
      return u.protocol === "http:" || u.protocol === "https:";
    } catch (_e) {
      return false;
    }
  }

  function isSafeImageSrc(val) {
    var raw = String(val == null ? "" : val);
    // before trim(): a control character (a tab or a line break too) can hide a scheme or a "//" from the checks below
    if (/[\x00-\x1f\x7f]/.test(raw)) return false;
    var s = raw.trim();
    if (!s || s.indexOf("//") === 0 || s.indexOf("\\") !== -1) return false;
    if (/^data:image\/(?:png|jpe?g|webp|gif)[;,]/i.test(s)) return true;
    if (/^[a-z][a-z0-9+.-]*:/i.test(s)) return false;
    return true;
  }

  function safeBarColor(val) {
    var s = String(val == null ? "" : val).trim().toLowerCase();
    if (!s) return "";
    var allowed = false;
    for (var i = 0; i < COLORS.length; i++) {
      if (s === COLORS[i]) { allowed = true; break; }
    }
    if (!allowed && (/^#([0-9a-f]{2})\1\1$/.test(s) || /^#([0-9a-f])\1\1$/.test(s))) {
      allowed = true;
    }
    if (!allowed) return "";
    if (global.CSS && typeof global.CSS.supports === "function" && !global.CSS.supports("color", s)) return "";
    return s;
  }

  function appendChildSafe(parent, child) {
    if (child === null || child === undefined || child === false || child === true) return;
    if (Array.isArray(child)) {
      for (var i = 0; i < child.length; i++) appendChildSafe(parent, child[i]);
      return;
    }
    if (typeof child === "object" && typeof child.nodeType === "number") {
      parent.appendChild(child);
      return;
    }
    parent.appendChild(parent.ownerDocument.createTextNode(String(child)));
  }

  function applyAttrs(node, attrs, isSvg) {
    if (!attrs || typeof attrs !== "object") return;
    var keys = Object.keys(attrs);
    for (var i = 0; i < keys.length; i++) {
      var k = keys[i];
      var v = attrs[k];
      if (v === undefined || v === null || v === false) continue;
      if (k === "class" || k === "className") {
        if (isSvg) node.setAttribute("class", String(v));
        else node.className = String(v);
      } else if (k === "style" && typeof v === "object") {
        var skeys = Object.keys(v);
        for (var s = 0; s < skeys.length; s++) {
          var prop = skeys[s];
          if (prop.indexOf("--") === 0) node.style.setProperty(prop, String(v[prop]));
          else node.style[prop] = v[prop];
        }
      } else if (k === "dataset" && typeof v === "object") {
        var dkeys = Object.keys(v);
        for (var d = 0; d < dkeys.length; d++) {
          node.dataset[dkeys[d]] = String(v[dkeys[d]]);
        }
      } else if (k.indexOf("on") === 0 && k.length > 2) {
        if (typeof v === "function") {
          node.addEventListener(k.slice(2).toLowerCase(), v);
        }
      } else if (k === "text" || k === "textContent") {
        node.textContent = String(v);
      } else if (k === "href") {
        if (isSafeHref(v)) node.setAttribute("href", String(v));
      } else if (k === "value" && !isSvg && ("value" in node)) {
        node.value = String(v);
      } else if (k === "disabled" || k === "checked" || k === "selected" || k === "readOnly") {
        node[k] = Boolean(v);
      } else if (k.toLowerCase().indexOf("html") === -1) {
        node.setAttribute(k, v === true ? "" : String(v));
      }
    }
  }

  function el(tag, attrs, children) {
    var doc = global.document;
    var node = doc.createElement(String(tag));
    // el(tag, children): with no attributes, the second argument is the children (el(tag, null, kids) keeps kids)
    if (children === undefined && attrs !== undefined &&
        (typeof attrs !== "object" || attrs === null || Array.isArray(attrs) || attrs.nodeType)) {
      children = attrs;
      attrs = null;
    }
    applyAttrs(node, attrs, false);
    if (children !== undefined) appendChildSafe(node, children);
    return node;
  }

  function svgEl(tag, attrs, children) {
    var doc = global.document;
    var node = doc.createElementNS(SVG_NS, String(tag));
    applyAttrs(node, attrs, true);
    if (children !== undefined) appendChildSafe(node, children);
    return node;
  }

  // ---- Motion & formatting helpers (README section 17) ----
  function clock(at) {
    var ms = typeof at === "number" && at < 1e11 ? at * 1000 : at;
    return new Date(ms).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
  }

  // The roll that each node shows now: a new count() on the same node ends the one before it.
  var rolling = new WeakMap();

  function decimals(n) {
    var s = String(n);
    var dot = s.indexOf(".");
    return dot === -1 || /e/i.test(s) ? 0 : Math.min(6, s.length - dot - 1);
  }

  // A number rolls to its new value in a quarter of a second (README section 17); with reduced motion, or with no
  // value before, it stands at once. A view that gets no animation frame (hidden) still shows the value at the end.
  function count(node, from, to, fmt) {
    var format = typeof fmt === "function" ? fmt : function (n) { return String(n); };
    if (!node) return;
    var token = {};
    rolling.set(node, token);
    var a = Number(from);
    var b = Number(to);
    if (look.still || from == null || !isFinite(a) || !isFinite(b) || a === b ||
        typeof global.requestAnimationFrame !== "function") {
      node.textContent = format(to);
      return;
    }
    var scale = Math.pow(10, Math.max(decimals(a), decimals(b)));
    var ms = 250;
    var t0 = null;
    function mine() {
      return rolling.get(node) === token;
    }
    function land() {
      if (mine()) {
        rolling.delete(node);
        node.textContent = format(to);
      }
    }
    function step(t) {
      if (!mine()) return;
      if (t0 === null) t0 = t;
      var k = Math.min(1, (t - t0) / ms);
      if (k >= 1 || !node.isConnected) return land();
      var eased = 1 - Math.pow(1 - k, 3);
      node.textContent = format(Math.round((a + (b - a) * eased) * scale) / scale);
      global.requestAnimationFrame(step);
    }
    global.requestAnimationFrame(step);
    global.setTimeout(land, ms + 150);
  }

  function flash(node) {
    if (!node || look.still) return;
    node.classList.remove("k-flash");
    void node.offsetWidth;
    node.classList.add("k-flash");
  }

  function spark(values) {
    var arr = Array.isArray(values) && values.length ? values : [0];
    var n = arr.length;
    var max = Math.max.apply(null, arr);
    var min = Math.min.apply(null, arr);
    var W = 100;
    var H = 26;
    var span = max - min || 1;
    var parts = [];
    for (var i = 0; i < n; i++) {
      var x = n === 1 ? W : (i / (n - 1)) * W;
      var y = H - 3 - ((arr[i] - min) / span) * (H - 7);
      parts.push((i ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(1));
    }
    var d = parts.join("");
    return svgEl("svg", {
      class: "k-spark",
      viewBox: "0 0 " + W + " " + H,
      preserveAspectRatio: "none",
      "aria-hidden": "true"
    }, [
      svgEl("path", { class: "ar", d: d + "L" + W + " " + H + "L0 " + H + "Z" }),
      svgEl("path", { class: "ln", d: d })
    ]);
  }

  function plain(n) {
    return Number(n).toLocaleString("en-GB");
  }

  // ---- Bars: thin bars with round tops on one baseline (README section 17) ----
  // A dim step of the accent for the row of days and the full colour for the newest bar. The value shows beside the
  // pointer, and over the bar that has the keys: Left and Right move between bars, Home and End go to the ends, and
  // Enter or Space picks a bar when spec.onPick is set. setItems() draws a new reading at once.
  function bars(spec) {
    spec = spec || {};
    var height = Math.max(80, Number(spec.height) || 150);
    var format = typeof spec.format === "function" ? spec.format : plain;
    var unit = spec.unit == null || spec.unit === "" ? "" : " " + String(spec.unit);
    var pickable = typeof spec.onPick === "function";
    var items = [];
    var geo = [];
    var picked = null;
    var keyAt = -1;
    var width = 0;
    var drawn = 560;
    var tipAt = -1;
    var tipHalf = 0;
    var tipTall = 0;
    var svg = null;
    var tip = el("div", { class: "k-tip", hidden: true, "aria-hidden": "true" });
    var card = el("div", { class: pickable ? "k-card k-bars k-pickable" : "k-card k-bars" }, [tip]);

    function normalize(list) {
      var out = [];
      var src = Array.isArray(list) ? list : [];
      for (var i = 0; i < src.length; i++) {
        var it = src[i] !== null && typeof src[i] === "object" ? src[i] : { value: src[i] };
        var n = Number(it.value);
        var label = it.label == null ? "" : String(it.label);
        out.push({
          value: isFinite(n) ? n : 0,
          label: label,
          name: it.name == null ? label : String(it.name),
          color: it.color == null ? null : String(it.color),
          item: src[i]
        });
      }
      return out;
    }

    function slotAt(i) {
      return svg ? svg.querySelector('.k-slot[data-i="' + i + '"]') : null;
    }

    function draw() {
      var hadKeys = svg !== null && svg.contains(global.document.activeElement);
      var W = drawn = Math.max(200, Math.round(width || Number(spec.width) || 560));
      var base = height - 20;
      var room = base - 24;         // headroom: the value over the tallest bar stays inside the card
      var n = items.length;
      var max = 0;
      for (var m = 0; m < n; m++) max = Math.max(max, items[m].value);
      var slot = n ? W / n : W;
      var bw = Math.max(2, Math.min(40, slot * 0.58));
      var longest = 1;
      for (var c = 0; c < n; c++) longest = Math.max(longest, items[c].label.length);
      var every = Math.max(1, Math.ceil(n / Math.max(1, Math.floor(W / (longest * 6.5 + 14)))));
      if (keyAt >= n || keyAt < 0) keyAt = n - 1;
      var kids = [];
      geo = [];
      for (var i = 0; i < n; i++) {
        var b = items[i];
        var bh = max > 0 && b.value > 0 ? Math.max(2, (b.value / max) * room) : 0;
        var x = i * slot + (slot - bw) / 2;
        var y = base - bh;
        var r = Math.min(3, bw / 2, bh);
        var d = bh > 0
          ? "M" + x + " " + base + "V" + (y + r) + "A" + r + " " + r + " 0 0 1 " + (x + r) + " " + y + "H" +
            (x + bw - r) + "A" + r + " " + r + " 0 0 1 " + (x + bw) + " " + (y + r) + "V" + base + "Z"
          : "M" + x + " " + base + "H" + (x + bw);
        var cls = "k-bar" + (i === n - 1 && spec.last !== false ? " last" : "") + (i === picked ? " on" : "");
        geo.push({ x: x + bw / 2, y: y });
        var barColor = safeBarColor(b.color);
        kids.push(svgEl("g", {
          class: "k-slot",
          "data-i": i,
          tabindex: i === keyAt ? "0" : "-1",
          role: pickable ? "button" : "img",
          "aria-pressed": pickable ? (i === picked ? "true" : "false") : null,
          "aria-label": (b.name || b.label) + ": " + format(b.value) + unit
        }, [
          svgEl("rect", { class: "k-hit", x: i * slot, y: 0, width: slot, height: base }),
          svgEl("path", { class: cls, d: d, style: barColor ? { "--c": barColor } : null })
        ]));
        if (b.label && (n - 1 - i) % every === 0) {
          kids.push(svgEl("text", { class: "k-lbl", x: x + bw / 2, y: height - 5, "text-anchor": "middle" }, b.label));
        }
      }
      kids.push(svgEl("path", { class: "k-axis", d: "M0 " + (base + 0.5) + "H" + W }));
      var next = svgEl("svg", {
        viewBox: "0 0 " + W + " " + height,
        width: "100%",
        height: height,
        role: "group",
        "aria-label": spec.label == null ? "Bars" : String(spec.label)
      }, kids);
      if (svg) card.replaceChild(next, svg);
      else card.insertBefore(next, tip);
      svg = next;
      card.classList.toggle("picked", picked !== null);
      if (hadKeys && slotAt(keyAt)) slotAt(keyAt).focus({ preventScroll: true });
    }

    function showTip(i, pointerY) {
      var b = items[i];
      var g = geo[i];
      if (!b || !g || !svg) { tip.hidden = true; return; }
      if (tipAt !== i || tip.hidden) {
        var name = b.name || b.label;
        clear(tip);
        appendChildSafe(tip, [name, name ? " " : "", el("b", {}, format(b.value)), unit]);
        tip.hidden = false;
        tipAt = i;
        tipHalf = tip.offsetWidth / 2;
        tipTall = tip.offsetHeight + 8;
      }
      var c = card.getBoundingClientRect();
      var s = svg.getBoundingClientRect();
      var k = s.width / drawn;
      var left = s.left - c.left + g.x * k;
      var top = s.top - c.top + g.y * k;
      if (pointerY != null) top = Math.min(top, pointerY - c.top);
      tip.style.left = Math.max(tipHalf + 2, Math.min(c.width - tipHalf - 2, left)) + "px";
      tip.style.top = Math.max(tipTall, top) + "px";     // inside the chart: it covers nothing over it
    }

    function keyed() {
      var a = global.document.activeElement;
      return a && a.classList && a.classList.contains("k-slot") && card.contains(a) ? Number(a.getAttribute("data-i")) : -1;
    }

    function moveKeys(i) {
      if (!items.length) return;
      var to = Math.max(0, Math.min(items.length - 1, i));
      var was = slotAt(keyAt);
      if (was) was.setAttribute("tabindex", "-1");
      keyAt = to;
      var g = slotAt(to);
      g.setAttribute("tabindex", "0");
      g.focus({ preventScroll: true });
    }

    function pick(i) {
      if (!pickable || !items[i]) return;
      picked = picked === i ? null : i;
      var all = svg.querySelectorAll(".k-slot");
      for (var j = 0; j < all.length; j++) {
        var on = Number(all[j].getAttribute("data-i")) === picked;
        all[j].setAttribute("aria-pressed", on ? "true" : "false");
        all[j].querySelector(".k-bar").classList.toggle("on", on);
      }
      card.classList.toggle("picked", picked !== null);
      spec.onPick(picked, picked === null ? null : items[picked].item);
    }

    function slotOf(ev) {
      var g = ev.target && ev.target.closest ? ev.target.closest(".k-slot") : null;
      return g && card.contains(g) ? Number(g.getAttribute("data-i")) : -1;
    }

    card.addEventListener("pointermove", function (ev) {
      var i = slotOf(ev);
      if (i >= 0) showTip(i, ev.clientY);
      else if (keyed() >= 0) showTip(keyed());
      else tip.hidden = true;
    });
    card.addEventListener("pointerleave", function () {
      if (keyed() >= 0) showTip(keyed());
      else tip.hidden = true;
    });
    card.addEventListener("focusin", function (ev) {
      var i = slotOf(ev);
      if (i < 0) return;
      keyAt = i;
      showTip(i);
    });
    card.addEventListener("focusout", function (ev) {
      if (!ev.relatedTarget || !card.contains(ev.relatedTarget)) tip.hidden = true;
    });
    card.addEventListener("click", function (ev) {
      var i = slotOf(ev);
      if (i < 0) return;
      pick(i);
      showTip(i, ev.clientY);       // a tap on the iPhone has no hover: the value shows at the tap
    });
    card.addEventListener("keydown", function (ev) {
      var i = keyed();
      if (i < 0) return;
      var to = ev.key === "ArrowRight" ? i + 1 : ev.key === "ArrowLeft" ? i - 1 :
        ev.key === "Home" ? 0 : ev.key === "End" ? items.length - 1 : null;
      if (to !== null) {
        ev.preventDefault();
        moveKeys(to);
      } else if (pickable && (ev.key === "Enter" || ev.key === " ")) {
        ev.preventDefault();
        pick(i);
      }
    });

    function measure() {
      if (!svg || !card.isConnected) return;
      var w = Math.round(svg.getBoundingClientRect().width);
      if (w > 0 && w !== width) {
        width = w;
        draw();
      }
    }

    if (typeof global.ResizeObserver === "function") {
      new global.ResizeObserver(measure).observe(card);
    }
    global.setTimeout(measure, 0);

    items = normalize(spec.items);
    draw();
    card.setItems = function (next) {
      items = normalize(next);
      if (picked !== null && picked >= items.length) picked = null;
      tip.hidden = true;
      tipAt = -1;
      draw();
      return card;
    };
    return card;
  }

  // ---- Pictures as the answers of a point (README section 17, as NeedPictures) ----
  // Each picture stands whole in its square, two in a row on the iPhone. A press on a picture opens it whole over the
  // page and picks nothing (Esc, Close or a press anywhere closes it); only the words under it pick.
  function view(src, words, from) {
    if (!isSafeImageSrc(src)) return function () {};
    var doc = global.document;
    var html = doc.documentElement;
    var was = html.style.overflow;
    var close = el("button", { type: "button", class: "k-view-x" }, "Close");
    var box = el("div", { class: "k-view", role: "dialog", "aria-modal": "true", "aria-label": words, tabindex: "-1" }, [
      close,
      el("img", { src: src, alt: words, decoding: "async" }),
      el("span", {}, words)
    ]);

    function onKey(ev) {
      if (ev.key === "Escape") {
        ev.preventDefault();
        ev.stopPropagation();
        end();
      } else if (ev.key === "Tab") {
        ev.preventDefault();          // the keys stay in the viewer while it is open
        close.focus({ preventScroll: true });
      }
    }

    function end() {
      if (!box.parentNode) return;
      box.parentNode.removeChild(box);
      html.style.overflow = was;
      doc.removeEventListener("keydown", onKey, true);
      if (from && from.isConnected) from.focus({ preventScroll: true });
    }

    box.addEventListener("click", function (ev) {
      ev.stopPropagation();
      end();
    });
    doc.addEventListener("keydown", onKey, true);
    html.style.overflow = "hidden";
    doc.body.appendChild(box);
    close.focus({ preventScroll: true });
    return end;
  }

  function pictures(spec) {
    spec = spec || {};
    var listItems = Array.isArray(spec.items) ? spec.items : [];
    var pickable = typeof spec.onPick === "function";
    var picked = spec.picked == null ? null : spec.picked;
    var grid = el("div", { class: "k-pics", role: "group", "aria-label": spec.label == null ? null : String(spec.label) });
    var cells = [];

    function sync() {
      for (var i = 0; i < cells.length; i++) {
        var on = cells[i].key === picked;
        cells[i].node.classList.toggle("on", on);
        if (pickable) cells[i].word.setAttribute("aria-pressed", on ? "true" : "false");
      }
    }

    for (var i = 0; i < listItems.length; i++) {
      (function (item, index) {
        item = item !== null && typeof item === "object" ? item : { src: item };
        var key = item.key == null ? index : item.key;
        var label = item.label == null ? "" : String(item.label);
        var rawSrc = String(item.src == null ? "" : item.src);
        var src = isSafeImageSrc(rawSrc) ? rawSrc.trim() : "";
        // a refused source gets no picture and no button that does nothing
        var see = src
          ? el("button", {
            type: "button",
            class: "k-pic-see",
            "aria-label": label ? "Open the picture: " + label : "Open the picture",
            onClick: function () { view(src, label, see); }
          }, [el("img", { src: src, alt: "", decoding: "async" })])
          : el("div", { class: "k-pic-see" });
        var word = pickable
          ? el("button", {
            type: "button",
            class: "k-pic-word",
            "aria-pressed": "false",
            onClick: function () {
              if (picked === key) return;
              picked = key;
              sync();
              spec.onPick(key, item);
            }
          }, label)
          : el("div", { class: "k-pic-word k-pic-cap" }, label);
        var node = el("div", { class: "k-pic" }, [see, word]);
        cells.push({ key: key, node: node, word: word });
        grid.appendChild(node);
      })(listItems[i], i);
    }
    sync();
    grid.setPicked = function (key) {
      picked = key == null ? null : key;
      sync();
      return grid;
    };
    return grid;
  }

  // ---- A slider for a what-if (README 5.4: "a what-if with sliders") ----
  // Grey at rest (section 17: the accent never stands on a control), with its value beside its label in tabular
  // figures. spec.onInput runs at each move, at once, and spec.onChange when the person lets go; range.set(v) shows a
  // new reading, and its value rolls.
  var rangeSeq = 0;

  function range(spec) {
    spec = spec || {};
    var min = isFinite(Number(spec.min)) ? Number(spec.min) : 0;
    var max = isFinite(Number(spec.max)) && Number(spec.max) > min ? Number(spec.max) : min + 100;
    var step = Number(spec.step) > 0 ? Number(spec.step) : 1;
    var format = typeof spec.format === "function" ? spec.format : plain;
    var id = "k-range-" + (++rangeSeq);
    var input = el("input", { type: "range", class: "k-slider", id: id, min: min, max: max, step: step });
    var out = el("output", { class: "k-range-v", for: id, "aria-hidden": "true" });
    var node = el("div", { class: "k-range" }, [
      el("div", { class: "k-range-h" }, [el("label", { for: id }, spec.label == null ? "" : String(spec.label)), out]),
      input
    ]);
    var shown = null;

    function paint(v, roll) {
      input.style.setProperty("--p", ((v - min) / (max - min)) * 100 + "%");
      input.setAttribute("aria-valuetext", String(format(v)));
      if (roll) {
        count(out, shown, v, format);
      } else {
        rolling.delete(out);
        out.textContent = format(v);
      }
      shown = v;
    }

    input.addEventListener("input", function () {
      var v = Number(input.value);
      paint(v, false);
      if (typeof spec.onInput === "function") spec.onInput(v);
    });
    input.addEventListener("change", function () {
      if (typeof spec.onChange === "function") spec.onChange(Number(input.value));
    });
    node.set = function (v) {
      input.value = String(v);
      paint(Number(input.value), true);
      return node;
    };
    Object.defineProperty(node, "value", { get: function () { return Number(input.value); } });
    input.value = String(spec.value == null ? min : spec.value);
    paint(Number(input.value), false);
    return node;
  }

  // ---- UI helpers (KPI bar/tiles, tabs, choices, note input, sortable/filterable table) ----
  // A large number with its label, a grey delta and a line of small values. A number value with spec.format rolls to
  // each new reading: tile.update(spec) changes only the fields that it names.
  function kpiTile(spec) {
    var tv = el("div", { class: "tv" });
    var tl = el("div", { class: "tl" });
    var td = el("div", { class: "td k-delta", hidden: true });
    var tile = el("div", { class: "k-tile" }, [tv, tl, td]);
    var now = null;
    var line = null;

    tile.update = function (next) {
      var was = now;
      now = Object.assign({}, was || {}, next || {});
      var format = typeof now.format === "function" ? now.format : plain;
      var v = now.value;
      if (typeof v === "number" && isFinite(v)) {
        count(tv, was && typeof was.value === "number" ? was.value : null, v, format);
      } else {
        rolling.delete(tv);
        tv.textContent = v == null ? "" : String(v);
      }
      tl.textContent = now.label == null ? "" : String(now.label);
      var hasDelta = now.delta != null && now.delta !== "";
      td.hidden = !hasDelta;
      td.textContent = hasDelta ? String(now.delta) : "";
      td.classList.toggle("up", hasDelta && now.direction === "up");
      td.classList.toggle("down", hasDelta && now.direction === "down");
      if (!was || "spark" in (next || {})) {
        var nextLine = Array.isArray(now.spark) && now.spark.length ? spark(now.spark) : null;
        if (line) tile.removeChild(line);
        if (nextLine) tile.appendChild(nextLine);
        line = nextLine;
      }
      return tile;
    };
    return tile.update(spec);
  }

  // A row of tiles that fits each width (393, 620, 1180 px). bar.update(items) gives each tile its new reading.
  function kpiBar(items) {
    var wrap = el("div", { class: "k-tiles" });
    var tiles = [];
    wrap.update = function (next) {
      var list = Array.isArray(next) ? next : [];
      for (var i = 0; i < list.length; i++) {
        if (tiles[i]) tiles[i].update(list[i]);
        else wrap.appendChild(tiles[i] = kpiTile(list[i]));
      }
      while (tiles.length > list.length) wrap.removeChild(tiles.pop());
      return wrap;
    };
    return wrap.update(items);
  }

  // ---- A meter for votes and progress (README section 17): the accent on a thin grey track ----
  // meter(0.4), or meter({ value: 3, max: 5, label: "Monday" }); meter.update(value) moves it to a new reading.
  function meter(value, spec) {
    if (value !== null && typeof value === "object") {
      spec = value;
      value = spec.value;
    }
    spec = spec || {};
    var max = Number(spec.max) > 0 ? Number(spec.max) : 1;
    var fill = el("i");
    var node = el("div", {
      class: "k-meter",
      role: "meter",
      "aria-valuemin": "0",
      "aria-valuemax": String(max),
      "aria-label": spec.label == null ? null : String(spec.label)
    }, [fill]);
    node.update = function (v) {
      var n = Number(v);
      n = isFinite(n) ? Math.max(0, Math.min(max, n)) : 0;
      fill.style.setProperty("--v", String(n / max));
      node.setAttribute("aria-valuenow", String(n));
      if (typeof spec.format === "function") node.setAttribute("aria-valuetext", String(spec.format(n)));
      return node;
    };
    return node.update(value);
  }

  function tabs(items, activeId, onSelect) {
    var listItems = Array.isArray(items) ? items : [];
    var current = activeId;
    var wrap = el("div", { class: "k-chips", role: "tablist" });
    var buttons = [];

    function sync() {
      for (var i = 0; i < buttons.length; i++) {
        var on = buttons[i].id === current;
        buttons[i].btn.classList.toggle("on", on);
        buttons[i].btn.setAttribute("aria-selected", on ? "true" : "false");
      }
    }

    for (var i = 0; i < listItems.length; i++) {
      (function (item) {
        var id = typeof item === "object" ? item.id : item;
        var label = typeof item === "object" ? item.label : String(item);
        var btn = el("button", {
          type: "button",
          role: "tab",
          onClick: function () {
            current = id;
            sync();
            if (typeof onSelect === "function") onSelect(id, item);
          }
        }, label);
        buttons.push({ id: id, btn: btn });
        wrap.appendChild(btn);
      })(listItems[i]);
    }
    sync();
    return wrap;
  }

  function choices(options, selected, onPick) {
    var listOpts = Array.isArray(options) ? options : [];
    var current = selected;
    var wrap = el("div", { class: "k-row k-choices" });
    var buttons = [];

    function sync() {
      for (var i = 0; i < buttons.length; i++) {
        var on = buttons[i].value === current;
        buttons[i].btn.classList.toggle("on", on);
        buttons[i].btn.setAttribute("aria-pressed", on ? "true" : "false");
      }
    }

    for (var i = 0; i < listOpts.length; i++) {
      (function (opt) {
        var val = typeof opt === "object" ? opt.value : opt;
        var label = typeof opt === "object" ? opt.label : String(opt);
        var btn = el("button", {
          type: "button",
          class: "k-btn",
          onClick: function () {
            current = val;
            sync();
            if (typeof onPick === "function") onPick(val, opt);
          }
        }, label);
        buttons.push({ value: val, btn: btn });
        wrap.appendChild(btn);
      })(listOpts[i]);
    }
    sync();
    return wrap;
  }

  function noteInput(spec) {
    spec = spec || {};
    var input = el("input", {
      type: "text",
      class: "k-field",
      value: spec.value == null ? "" : String(spec.value),
      placeholder: spec.placeholder == null ? "Add a note" : String(spec.placeholder),
      onInput: function () {
        if (typeof spec.onInput === "function") spec.onInput(input.value);
      },
      onKeydown: function (ev) {
        if (ev.key === "Enter" && typeof spec.onSubmit === "function") {
          ev.preventDefault();
          spec.onSubmit(input.value, input);
        }
      }
    });
    var kids = [input];
    if (spec.buttonLabel !== false) {
      kids.push(el("button", {
        type: "button",
        class: "k-btn",
        onClick: function () {
          if (typeof spec.onSubmit === "function") spec.onSubmit(input.value, input);
        }
      }, spec.buttonLabel || "Save"));
    }
    return el("div", { class: "k-note" }, kids);
  }

  // A table that sorts and filters, with no sticky part. table.setRows(rows) takes a new reading: each row keeps its
  // place by its key (spec.rowKey: a field name or a function of the row; else row.key), a row whose shown values did
  // not change stays as it is (with the scroll, the focus and the pointer on it), and only a changed or a new row gets
  // the grey tint of 0.3 s. A sort or a filter shows another list, which stands at once.
  function table(spec) {
    spec = spec || {};
    var columns = Array.isArray(spec.columns) ? spec.columns : [];
    var data = Array.isArray(spec.rows) ? spec.rows.slice() : [];
    var sortBy = spec.sortBy || null;
    var sortDir = spec.sortDir === "desc" ? -1 : 1;
    var filterQuery = "";
    var emptyText = spec.emptyText || "No matching rows.";
    var clickable = typeof spec.onRowClick === "function";
    var field = typeof spec.rowKey === "string" ? spec.rowKey : "key";
    var keyOf = typeof spec.rowKey === "function" ? spec.rowKey : function (row) {
      return row != null && row[field] != null ? row[field] : null;
    };
    var shownRows = new Map();
    var heads = [];
    var emptyRow = null;
    var serializer = null;

    var root = el("div", { class: "k-tbl-section" });
    var thead = el("thead");
    var tbody = el("tbody");
    var tbl = el("table", { class: "k-tbl" }, [thead, tbody]);
    var wrap = el("div", { class: "k-tblwrap" }, [tbl]);

    if (spec.filterable) {
      var filterField = el("input", {
        type: "search",
        class: "k-field",
        placeholder: spec.filterPlaceholder || "Filter rows",
        onInput: function () {
          filterQuery = filterField.value.trim().toLowerCase();
          renderBody(false);
        }
      });
      root.appendChild(el("div", { class: "k-tbl-bar" }, [filterField]));
    }
    root.appendChild(wrap);

    function cellRaw(row, col) {
      if (typeof col.value === "function") return col.value(row);
      return row != null ? row[col.key] : "";
    }

    function renderHead() {
      var tr = el("tr");
      for (var i = 0; i < columns.length; i++) {
        (function (col) {
          var label = el(col.sortable === false ? "span" : "button", col.sortable === false ? { class: "k-th" } : {
            type: "button",
            onClick: function () {
              if (sortBy === col.key) sortDir = -sortDir;
              else {
                sortBy = col.key;
                sortDir = col.numeric ? -1 : 1;
              }
              syncHead();
              renderBody(false);
            }
          });
          var th = el("th", { class: col.numeric ? "num" : "", scope: "col" }, [label]);
          heads.push({ col: col, th: th, label: label });
          tr.appendChild(th);
        })(columns[i]);
      }
      thead.appendChild(tr);
      syncHead();
    }

    // The head changes in place, so a button that has the keys keeps them after a sort.
    function syncHead() {
      for (var i = 0; i < heads.length; i++) {
        var h = heads[i];
        var on = sortBy !== null && sortBy === h.col.key;
        var name = h.col.label != null ? String(h.col.label) : String(h.col.key || "");
        h.label.textContent = name + (on ? (sortDir > 0 ? " \u25B2" : " \u25BC") : "");
        h.th.setAttribute("aria-sort", on ? (sortDir > 0 ? "ascending" : "descending") : "none");
      }
    }

    function sigOf(content) {
      if (content == null || content === false || content === true) return "";
      if (Array.isArray(content)) return content.map(sigOf).join("\u0002");
      if (typeof content === "object" && typeof content.nodeType === "number") {
        serializer = serializer || new global.XMLSerializer();
        return serializer.serializeToString(content);
      }
      return String(content);
    }

    function cellsOf(row) {
      var out = [];
      for (var j = 0; j < columns.length; j++) {
        var col = columns[j];
        var content;
        if (typeof col.render === "function") {
          content = col.render(row);
        } else {
          var raw = cellRaw(row, col);
          content = raw == null ? "" : String(raw);
        }
        out.push({ content: content, sig: sigOf(content) });
      }
      return out;
    }

    function makeRow(entry, cells) {
      var tr = el("tr", clickable ? {
        class: "k-clickable",
        tabindex: "0",
        onClick: function () { spec.onRowClick(entry.row); },
        onKeydown: function (ev) {
          if (ev.key === "Enter" && ev.target === tr) {
            ev.preventDefault();
            spec.onRowClick(entry.row);
          }
        }
      } : {});
      entry.tds = [];
      for (var j = 0; j < columns.length; j++) {
        var cls = [];
        if (columns[j].numeric) cls.push("num");
        if (columns[j].muted) cls.push("mu");
        var td = el("td", { class: cls.join(" ") }, cells[j].content);
        entry.tds.push(td);
        tr.appendChild(td);
      }
      entry.tr = tr;
      entry.sigs = cells.map(function (c) { return c.sig; });
    }

    function renderBody(fresh, before) {
      var shown = data.filter(function (row) {
        if (!filterQuery) return true;
        for (var i = 0; i < columns.length; i++) {
          var v = cellRaw(row, columns[i]);
          if (v != null && String(v).toLowerCase().indexOf(filterQuery) !== -1) return true;
        }
        return false;
      });
      if (sortBy) {
        var sortCol = null;
        for (var c = 0; c < columns.length; c++) {
          if (columns[c].key === sortBy) { sortCol = columns[c]; break; }
        }
        if (sortCol) {
          shown.sort(function (a, b) {
            var va = cellRaw(a, sortCol);
            var vb = cellRaw(b, sortCol);
            if (va == null && vb == null) return 0;
            if (va == null) return 1;
            if (vb == null) return -1;
            if (typeof va === "number" && typeof vb === "number") return (va - vb) * sortDir;
            return String(va).localeCompare(String(vb)) * sortDir;
          });
        }
      }

      var next = new Map();
      var order = [];
      var changed = [];
      for (var r = 0; r < shown.length; r++) {
        var row = shown[r];
        var k = keyOf(row);
        k = k == null ? "#" + data.indexOf(row) : "=" + String(k);
        while (next.has(k)) k += "'";
        var cells = cellsOf(row);
        var entry = shownRows.get(k);
        if (!entry) {
          entry = { row: row };
          makeRow(entry, cells);
          if (fresh && before && !before.has(k)) changed.push(entry.tr);
        } else {
          entry.row = row;
          var moved = false;
          for (var j = 0; j < cells.length; j++) {
            if (entry.sigs[j] === cells[j].sig) continue;
            clear(entry.tds[j]);
            appendChildSafe(entry.tds[j], cells[j].content);
            entry.sigs[j] = cells[j].sig;
            moved = true;
          }
          if (moved && fresh) changed.push(entry.tr);
        }
        next.set(k, entry);
        order.push(entry.tr);
      }

      shownRows.forEach(function (entry, k) {
        if (!next.has(k) && entry.tr.parentNode === tbody) tbody.removeChild(entry.tr);
      });
      shownRows = next;
      if (!order.length) {
        emptyRow = emptyRow || el("tr", null, [
          el("td", { class: "k-empty", colSpan: Math.max(1, columns.length) }, emptyText)
        ]);
        if (emptyRow.parentNode !== tbody) tbody.appendChild(emptyRow);
      } else if (emptyRow && emptyRow.parentNode === tbody) {
        tbody.removeChild(emptyRow);
      }
      // only the rows out of place move; a row that had the keys and moved gets them back
      var keys = global.document.activeElement;
      for (var p = 0; p < order.length; p++) {
        if (tbody.children[p] !== order[p]) tbody.insertBefore(order[p], tbody.children[p] || null);
      }
      if (keys && keys !== global.document.activeElement && tbody.contains(keys)) keys.focus({ preventScroll: true });
      for (var f = 0; f < changed.length; f++) flash(changed[f]);
    }

    function keysOf(rowsNow) {
      var out = new Set();
      for (var i = 0; i < rowsNow.length; i++) {
        var k = keyOf(rowsNow[i]);
        out.add(k == null ? "#" + i : "=" + String(k));
      }
      return out;
    }

    renderHead();
    renderBody(false);
    root.setRows = function (nextRows) {
      var before = keysOf(data);
      data = Array.isArray(nextRows) ? nextRows.slice() : [];
      renderBody(true, before);
      return root;
    };
    return root;
  }

  var api = {
    // Door calls
    who: who,
    rows: rows,
    set: set,
    put: set,
    add: add,
    remove: remove,
    strike: strike,
    onChange: onChange,
    openLink: openLink,
    list: list,
    // Safe DOM helpers
    text: text,
    el: el,
    svgEl: svgEl,
    clear: clear,
    // Look & UI helpers
    COLORS: COLORS,
    look: look,
    clock: clock,
    count: count,
    flash: flash,
    spark: spark,
    bars: bars,
    pictures: pictures,
    meter: meter,
    range: range,
    kpiTile: kpiTile,
    kpiBar: kpiBar,
    tabs: tabs,
    choices: choices,
    noteInput: noteInput,
    table: table,
    // Bridge / test hooks
    setBridge: setBridge,
    resetMock: resetMock,
    _emitChange: emitChange
  };

  global.FleetPage = api;
  global.fleet = api;
})(typeof window !== "undefined" ? window : globalThis);
