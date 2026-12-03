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

  // ---- Change listeners (live updates from the box's wait loop) ----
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
      links: [],
      prepared: []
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
    if (call === "prepare") {
      mockState.prepared.push(String(args.name || ""));
      return Promise.resolve({ ok: true, name: String(args.name || "") });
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

  function set(listName, key, value, opts) {
    var args = { list: String(listName), op: "put", key: String(key), value: value };
    var rev = extractRevision(opts);
    if (rev !== undefined) args.revision = rev;
    return callDoor("set", args);
  }

  function add(listName, value) {
    return callDoor("add", { list: String(listName), op: "add", value: value });
  }

  function remove(listName, key, opts) {
    var args = { list: String(listName), op: "remove", key: String(key) };
    var rev = extractRevision(opts);
    if (rev !== undefined) args.revision = rev;
    return callDoor("remove", args);
  }

  function strike(listName, key, opts) {
    var args = { list: String(listName), op: "strike", key: String(key) };
    var rev = extractRevision(opts);
    if (rev !== undefined) args.revision = rev;
    return callDoor("strike", args);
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

  function prepare(name) {
    return callDoor("prepare", { name: String(name) });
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
    if (attrs !== undefined && (typeof attrs !== "object" || attrs === null || Array.isArray(attrs) || attrs.nodeType)) {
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

  function count(node, from, to, fmt) {
    var format = typeof fmt === "function" ? fmt : function (n) { return String(n); };
    if (!node) return;
    if (look.still || from == null || from === to || typeof global.requestAnimationFrame !== "function") {
      node.textContent = format(to);
      return;
    }
    var t0 = global.performance ? global.performance.now() : Date.now();
    var ms = 250;
    function step(t) {
      var k = Math.min(1, (t - t0) / ms);
      var eased = 1 - Math.pow(1 - k, 3);
      node.textContent = format(Math.round(from + (to - from) * eased));
      if (k < 1 && node.isConnected) global.requestAnimationFrame(step);
    }
    global.requestAnimationFrame(step);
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

  // ---- UI helpers (KPI bar/tiles, tabs, choices, note input, sortable/filterable table) ----
  function kpiTile(spec) {
    spec = spec || {};
    var kids = [
      el("div", { class: "tv" }, spec.value == null ? "" : String(spec.value)),
      el("div", { class: "tl" }, spec.label == null ? "" : String(spec.label))
    ];
    if (spec.delta != null && spec.delta !== "") {
      var cls = "td k-delta";
      if (spec.direction === "up") cls += " up";
      else if (spec.direction === "down") cls += " down";
      kids.push(el("div", { class: cls }, String(spec.delta)));
    }
    if (Array.isArray(spec.spark) && spec.spark.length) {
      kids.push(spark(spec.spark));
    }
    return el("div", { class: "k-tile" }, kids);
  }

  function kpiBar(items) {
    var tiles = [];
    if (Array.isArray(items)) {
      for (var i = 0; i < items.length; i++) tiles.push(kpiTile(items[i]));
    }
    return el("div", { class: "k-tiles" }, tiles);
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

  function table(spec) {
    spec = spec || {};
    var columns = Array.isArray(spec.columns) ? spec.columns : [];
    var data = Array.isArray(spec.rows) ? spec.rows.slice() : [];
    var sortBy = spec.sortBy || null;
    var sortDir = spec.sortDir === "desc" ? -1 : 1;
    var filterQuery = "";
    var emptyText = spec.emptyText || "No matching rows.";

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
          renderBody();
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
      clear(thead);
      var tr = el("tr");
      for (var i = 0; i < columns.length; i++) {
        (function (col) {
          var thCls = col.numeric ? "num" : "";
          var label = col.label != null ? String(col.label) : String(col.key || "");
          var suffix = sortBy === col.key ? (sortDir > 0 ? " \u25B2" : " \u25BC") : "";
          var btn = el("button", {
            type: "button",
            onClick: function () {
              if (col.sortable === false) return;
              if (sortBy === col.key) sortDir = -sortDir;
              else {
                sortBy = col.key;
                sortDir = col.numeric ? -1 : 1;
              }
              renderHead();
              renderBody();
            }
          }, label + suffix);
          tr.appendChild(el("th", { class: thCls }, [btn]));
        })(columns[i]);
      }
      thead.appendChild(tr);
    }

    function renderBody() {
      clear(tbody);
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
      if (!shown.length) {
        tbody.appendChild(el("tr", null, [
          el("td", { class: "k-empty", colSpan: Math.max(1, columns.length) }, emptyText)
        ]));
        return;
      }
      for (var r = 0; r < shown.length; r++) {
        (function (row) {
          var trAttrs = typeof spec.onRowClick === "function"
            ? { class: "k-clickable", onClick: function () { spec.onRowClick(row); } }
            : null;
          var tr = el("tr", trAttrs);
          for (var j = 0; j < columns.length; j++) {
            var col = columns[j];
            var tdCls = [];
            if (col.numeric) tdCls.push("num");
            if (col.muted) tdCls.push("mu");
            var content;
            if (typeof col.render === "function") {
              content = col.render(row);
            } else {
              var raw = cellRaw(row, col);
              content = raw == null ? "" : String(raw);
            }
            tr.appendChild(el("td", { class: tdCls.join(" ") }, content));
          }
          tbody.appendChild(tr);
        })(shown[r]);
      }
    }

    renderHead();
    renderBody();
    root.setRows = function (nextRows) {
      data = Array.isArray(nextRows) ? nextRows.slice() : [];
      renderBody();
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
    prepare: prepare,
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
