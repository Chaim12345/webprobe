// WebProbe's DOM Invader: what runs in every new document of the launched
// browser before the page's own scripts. In a document WebProbe found in
// scope it watches where the canary goes and tells WebProbe. In any other
// document it takes the reporting function away and waits for a signal that
// never comes: nothing of the page is replaced there.
//
// The page is not trusted. Three rules keep it from forging or reading results:
// 1. Nothing is kept where the page can see it. Each result leaves at once.
// 2. Every function used after the start is saved here first and called
//    through the saved `apply`, so a function the page replaces is never used.
// 3. Each result starts with SECRET, which is in no function the page can
//    reach or print. The script is strict, so the page cannot walk up the
//    call stack to these functions either.
// WebProbe itself takes a result only from a document it has checked.
(function () {
  "use strict";
  var send = window["%BINDING%"];
  // Gone before the page runs.
  try { delete window["%BINDING%"]; } catch (e) {}
  if (typeof send !== "function") { return; }

  var apply = Reflect.apply;
  var construct = Reflect.construct;
  var getOwn = Object.getOwnPropertyDescriptor;
  var define = Object.defineProperty;
  var create = Object.create;
  var stringify = JSON.stringify;
  var ErrorCtor = Error;
  var indexOf = String.prototype.indexOf;
  var slice = String.prototype.slice;
  var lower = String.prototype.toLowerCase;
  var listen = EventTarget.prototype.addEventListener;
  var realTimeout = window.setTimeout;

  var SECRET = %SECRET%;
  var CANARY = %CANARY%;

  function has(text, part) { return apply(indexOf, text, [part]) >= 0; }
  function cut(text, from, to) { return apply(slice, text, [from, to]); }
  function withoutFragment(url) {
    var at = apply(indexOf, url, ["#"]);
    return at < 0 ? url : cut(url, 0, at);
  }

  // WebProbe checks the address of each document against the target scope
  // before it is asked for. For one in scope it adds a second, small script
  // that runs right after this one and names the address in an event. The
  // event's name is in no place a page can read, so a page cannot send it.
  var here = withoutFragment(location.href);
  // An empty frame has no address of its own. What is in it was written by
  // the document that holds it, so it is watched when that document is. The
  // holder's address can only be read by a frame of the same site.
  try {
    var around = window;
    for (var depth = 0; depth < 8 && (here === "about:blank" || here === "about:srcdoc"); depth++) {
      if (around.parent === around) { break; }
      around = around.parent;
      here = withoutFragment(around.location.href);
    }
  } catch (e) { here = ""; }
  var started = false;
  try {
    apply(listen, window, ["%SIGNAL%", function (event) {
      try {
        var allowed = event.detail;
        for (var i = 0; !started && i < allowed.length; i++) {
          if (allowed[i] === here) { started = true; watch(); }
        }
      } catch (e) {}
    }]);
  } catch (e) {}

  function watch() {
    var MAX_REPORTS = 300;
    var reports = 0;
    var seen = create(null);

    // The call stack, as the script engine gives it. A page that formats its
    // own stacks gets none taken: its text could say anything.
    function stack() {
      try {
        if (ErrorCtor.prepareStackTrace !== undefined) { return ""; }
        var text = new ErrorCtor().stack;
        return typeof text === "string" ? cut(text, 0, 6000) : "";
      } catch (e) { return ""; }
    }

    function report(kind, name, value, wantStack) {
      try {
        var at = apply(indexOf, value, [CANARY]);
        if (at < 0 || reports >= MAX_REPORTS) { return; }
        var key = kind + "\n" + name + "\n" + (wantStack ? "1" : "0") + "\n" + cut(value, 0, 2000);
        if (seen[key]) { return; }
        seen[key] = 1;
        reports++;
        var from = at > 150 ? at - 150 : 0;
        var message = create(null);
        message.k = kind;
        message.n = name;
        message.v = cut(value, from, from + 400);
        message.o = from;
        message.l = value.length;
        message.u = location.href;
        message.s = wantStack ? stack() : "";
        message.m = reports >= MAX_REPORTS ? 1 : 0;
        send(SECRET + stringify(message));
      } catch (e) {}
    }

    // The text of a sink's argument, without running code of the page: a plain
    // string, or one of the browser's own wrappers of a string. Anything else
    // would need the page's own toString, and is left alone.
    var wrappers = [];
    var wrapperNames = ["TrustedHTML", "TrustedScript", "TrustedScriptURL", "URL"];
    for (var w = 0; w < wrapperNames.length; w++) {
      try {
        var d0 = getOwn(window[wrapperNames[w]].prototype, "toString");
        if (d0 && typeof d0.value === "function") { wrappers[wrappers.length] = d0.value; }
      } catch (e) {}
    }
    function textOf(value) {
      if (typeof value === "string") { return value; }
      if (value === null || typeof value !== "object") { return null; }
      for (var n = 0; n < wrappers.length; n++) {
        try { return apply(wrappers[n], value, []); } catch (e) {}
      }
      return null;
    }
    function sink(name, value) {
      var text = textOf(value);
      if (text !== null) { report("sink", name, text, true); }
      else if (CLOBBERING) { clobbered(name, value); }
    }

    // DOM clobbering, only when it was asked for. A page that reads a name
    // of `window` or `document` that it did not define gets an element
    // instead, when the document has one with that id or name. Such a read
    // cannot be watched, but its end can: a sink that is given an element,
    // or a list of elements, where it expects text.
    var CLOBBERING = %CLOBBERING%;
    var nodeType = getOwn(Node.prototype, "nodeType").get;
    var nodeNameOf = getOwn(Node.prototype, "nodeName").get;
    var attribute = Element.prototype.getAttribute;
    var listLength = getOwn(HTMLCollection.prototype, "length").get;
    var clobbers = 0;
    function clobbered(name, value) {
      try {
        if (value === null || typeof value !== "object" || clobbers >= 50) { return; }
        var what = null;
        try {
          if (apply(nodeType, value, []) === 1) {
            var id = apply(attribute, value, ["id"]);
            var named = apply(attribute, value, ["name"]);
            what = "<" + apply(lower, apply(nodeNameOf, value, []), [])
              + (typeof id === "string" ? " id=\"" + cut(id, 0, 80) + "\"" : "")
              + (typeof named === "string" ? " name=\"" + cut(named, 0, 80) + "\"" : "") + ">";
          }
        } catch (e) {}
        if (what === null) {
          try { what = "a list of " + apply(listLength, value, []) + " elements"; } catch (e) { return; }
        }
        var key = "clobber\n" + name + "\n" + what;
        if (seen[key]) { return; }
        seen[key] = 1;
        clobbers++;
        var message = create(null);
        message.k = "clobber";
        message.n = name;
        message.v = what;
        message.o = 0;
        message.l = what.length;
        message.u = location.href;
        message.s = stack();
        message.m = 0;
        send(SECRET + stringify(message));
      } catch (e) {}
    }

    // Replace the method `name` of `owner`: argument `which` is the sink value.
    function method(owner, name, sinkName, which) {
      try {
        var d = getOwn(owner, name);
        if (!d || typeof d.value !== "function") { return; }
        var original = d.value;
        d.value = function () {
          sink(sinkName, arguments[which]);
          return apply(original, this, arguments);
        };
        define(owner, name, d);
      } catch (e) {}
    }
    // Replace the setter of the property `name` of `owner`.
    function setter(owner, name, sinkName, only) {
      try {
        var d = getOwn(owner, name);
        if (!d || !d.set || !d.configurable) { return; }
        var original = d.set;
        d.set = function (value) {
          if (!only || only(this)) { sink(sinkName, value); }
          return apply(original, this, [value]);
        };
        define(owner, name, d);
      } catch (e) {}
    }
    // Replace the getter of the property `name` of `owner`: a source the page reads.
    function getter(owner, name, sourceName) {
      try {
        var d = getOwn(owner, name);
        if (!d || !d.get || !d.configurable) { return; }
        var original = d.get;
        d.get = function () {
          var value = apply(original, this, []);
          if (typeof value === "string") { report("source", sourceName, value, true); }
          return value;
        };
        define(owner, name, d);
      } catch (e) {}
    }

    var doc = Document.prototype;
    var element = Element.prototype;
    // The real readers of three sources, kept for `look` below.
    function reader(owner, name) {
      var d = getOwn(owner, name);
      return d && d.get ? d.get : function () { return null; };
    }
    var realCookie = reader(doc, "cookie");
    var realReferrer = reader(doc, "referrer");
    var realName = reader(window, "name");

    // --- Sinks. The names are those of the scanner's DOM checks. ---
    function eachArgument(owner, name, sinkName) {
      try {
        var d = getOwn(owner, name);
        if (!d || typeof d.value !== "function") { return; }
        var original = d.value;
        d.value = function () {
          for (var a = 0; a < arguments.length; a++) { sink(sinkName, arguments[a]); }
          return apply(original, this, arguments);
        };
        define(owner, name, d);
      } catch (e) {}
    }
    eachArgument(doc, "write", "document.write");
    eachArgument(doc, "writeln", "document.writeln");
    setter(element, "innerHTML", "element.innerHTML");
    setter(element, "outerHTML", "element.outerHTML");
    method(element, "insertAdjacentHTML", "element.insertAdjacentHTML", 1);
    setter(HTMLIFrameElement.prototype, "srcdoc", "iframe.srcdoc");

    // Code from text. A page that calls `eval` on names of the function it is
    // in gets the global ones instead while this is on: a replaced `eval` is
    // an indirect one.
    try {
      var realEval = window.eval;
      window.eval = function (code) {
        sink("eval", code);
        return realEval(code);
      };
    } catch (e) {}
    try {
      var RealFunction = Function;
      var watched = function () {
        for (var a = 0; a < arguments.length; a++) { sink("Function", arguments[a]); }
        return construct(RealFunction, arguments);
      };
      watched.prototype = RealFunction.prototype;
      define(RealFunction.prototype, "constructor", { value: watched, writable: true, configurable: true });
      window.Function = watched;
    } catch (e) {}
    function timer(name) {
      try {
        var original = window[name];
        window[name] = function (handler) {
          if (typeof handler === "string") { sink(name, handler); }
          return apply(original, this === undefined ? window : this, arguments);
        };
      } catch (e) {}
    }
    timer("setTimeout");
    timer("setInterval");

    // Where the page goes. The addresses of `location` cannot be replaced, but
    // the browser announces each move the script starts. Nothing is stopped.
    method(window, "open", "window.open", 0);
    try {
      if (typeof navigation === "object" && navigation !== null) {
        apply(listen, navigation, ["navigate", function (event) {
          try {
            var to = event.destination;
            if (!to || to.sameDocument || event.formData || event.userInitiated) { return; }
            if (typeof to.url === "string") { report("sink", "location", to.url, true); }
          } catch (e) {}
        }]);
      }
    } catch (e) {}

    // What the page stores, sends and changes.
    setter(doc, "cookie", "document.cookie");
    setter(doc, "domain", "document.domain");
    setter(doc, "title", "document.title");
    setter(window, "name", "window.name");
    try {
      var local = window.localStorage;
      var session = window.sessionStorage;
      var d1 = getOwn(Storage.prototype, "setItem");
      var realSetItem = d1.value;
      d1.value = function (key, value) {
        var area = this === local ? "localStorage" : this === session ? "sessionStorage" : null;
        if (area !== null) {
          sink(area + ".setItem.name", key);
          sink(area + ".setItem.value", value);
        }
        return apply(realSetItem, this, arguments);
      };
      define(Storage.prototype, "setItem", d1);
    } catch (e) {}
    method(History.prototype, "pushState", "history.pushState", 2);
    method(History.prototype, "replaceState", "history.replaceState", 2);
    method(JSON, "parse", "JSON.parse", 0);
    method(doc, "evaluate", "document.evaluate", 0);
    method(XMLHttpRequest.prototype, "open", "xhr.open.url", 1);
    try {
      var d2 = getOwn(XMLHttpRequest.prototype, "setRequestHeader");
      var realHeader = d2.value;
      d2.value = function (name, value) {
        sink("xhr.setRequestHeader.name", name);
        sink("xhr.setRequestHeader.value", value);
        return apply(realHeader, this, arguments);
      };
      define(XMLHttpRequest.prototype, "setRequestHeader", d2);
    } catch (e) {}
    try {
      var RealSocket = WebSocket;
      var socket = function (url) {
        sink("websocket", url);
        // Without `new` the real one refuses, as it always did.
        if (new.target === undefined) { return RealSocket(url); }
        return construct(RealSocket, arguments, new.target);
      };
      socket.prototype = RealSocket.prototype;
      socket.CONNECTING = 0; socket.OPEN = 1; socket.CLOSING = 2; socket.CLOSED = 3;
      window.WebSocket = socket;
    } catch (e) {}

    // Properties of elements that take markup, script or an address.
    var nodeName = getOwn(Node.prototype, "nodeName").get;
    function isScript(node) {
      try { return apply(nodeName, node, []) === "SCRIPT"; } catch (e) { return false; }
    }
    setter(Node.prototype, "textContent", "script.text", isScript);
    setter(HTMLElement.prototype, "innerText", "script.text", isScript);
    setter(HTMLScriptElement.prototype, "textContent", "script.text");
    setter(HTMLScriptElement.prototype, "innerText", "script.text");
    setter(HTMLScriptElement.prototype, "text", "script.text");
    setter(HTMLInputElement.prototype, "value", "input.value");
    setter(HTMLAnchorElement.prototype, "href", "anchor.href");
    setter(HTMLAnchorElement.prototype, "target", "anchor.target");
    setter(HTMLFormElement.prototype, "action", "form.action");
    setter(HTMLButtonElement.prototype, "formAction", "button.formaction");
    setter(HTMLInputElement.prototype, "formAction", "input.formaction");
    var ATTRIBUTES = %ATTRIBUTES%;
    try {
      var d3 = getOwn(element, "setAttribute");
      var realSetAttribute = d3.value;
      d3.value = function (name, value) {
        if (typeof name === "string" && typeof value === "string" && has(value, CANARY)) {
          var known = apply(lower, name, []);
          for (var a = 0; a < ATTRIBUTES.length; a++) {
            if (ATTRIBUTES[a] === known) { sink("element.setAttribute." + known, value); }
          }
        }
        return apply(realSetAttribute, this, arguments);
      };
      define(element, "setAttribute", d3);
    } catch (e) {}

    // --- Web messages. ---
    // Each message this window gets is told to WebProbe, and after the
    // page's own handlers have run, which parts of it they read. A handler
    // that never reads where a message comes from trusts every sender.
    try {
      var MAX_MESSAGES = 100;
      var messages = 0;
      var listeners = 0;
      // The message being handled now, and what was read of it.
      var handled = null;
      var read = null;
      var part = function (name, flag) {
        var d = getOwn(MessageEvent.prototype, name);
        var original = d.get;
        d.get = function () {
          if (handled !== null && this === handled) { read[flag] = 1; }
          return apply(original, this, []);
        };
        define(MessageEvent.prototype, name, d);
        return original;
      };
      var realData = part("data", "d");
      var realOrigin = part("origin", "o");
      var realSource = part("source", "s");
      var later = window.setTimeout;
      var tell = function (message) {
        try { send(SECRET + stringify(message)); } catch (e) {}
      };
      apply(listen, window, ["message", function (event) {
        try {
          if (messages >= MAX_MESSAGES) { return; }
          messages++;
          var data = apply(realData, event, []);
          var kind = typeof data === "string" ? "text" : "json";
          var text = kind === "text" ? data : stringify(data);
          if (typeof text !== "string") { kind = "other"; text = ""; }
          var from = apply(realSource, event, []);
          var message = create(null);
          message.k = "message";
          message.i = messages;
          message.v = cut(text, 0, 4000);
          message.l = text.length;
          message.t = kind;
          message.g = apply(realOrigin, event, []);
          message.r = from === window ? "this window" : from === null ? "none"
            : from === window.parent ? "the frame around it" : from === window.opener ? "the window that opened it" : "another window";
          // No script can change this property of an event.
          message.w = event.isTrusted ? 1 : 0;
          message.h = listeners;
          message.u = location.href;
          tell(message);
          var mine = create(null);
          mine.k = "handled"; mine.i = messages; mine.d = 0; mine.o = 0; mine.s = 0;
          handled = event;
          read = mine;
          // After every handler of the page has had the message.
          apply(later, window, [function () {
            if (handled === event) { handled = null; }
            tell(mine);
          }, 0]);
        } catch (e) {}
      }, true]);
      // How many handlers the page has for messages.
      var d5 = getOwn(EventTarget.prototype, "addEventListener");
      var realListen = d5.value;
      d5.value = function (type) {
        if (type === "message" && (this === window || this === undefined)) { listeners++; }
        return apply(realListen, this, arguments);
      };
      define(EventTarget.prototype, "addEventListener", d5);
      var d6 = getOwn(window, "onmessage");
      if (d6 && d6.set && d6.configurable) {
        var realOnMessage = d6.set;
        d6.set = function (handler) {
          if (typeof handler === "function") { listeners++; }
          return apply(realOnMessage, this, [handler]);
        };
        define(window, "onmessage", d6);
      }
      // A message this window sends to itself with the canary in it.
      var d7 = getOwn(window, "postMessage");
      var realPost = d7.value;
      d7.value = function (message) {
        try {
          var text = typeof message === "string" ? message : stringify(message);
          if (typeof text === "string") { report("sink", "postMessage", text, true); }
        } catch (e) {}
        return apply(realPost, this, arguments);
      };
      define(window, "postMessage", d7);
    } catch (e) {}

    // --- Sources. ---
    // Read by the page: the place of the read is known.
    getter(doc, "cookie", "document.cookie");
    getter(doc, "referrer", "document.referrer");
    getter(window, "name", "window.name");
    try {
      var d4 = getOwn(Storage.prototype, "getItem");
      var realGetItem = d4.value;
      d4.value = function () {
        var value = apply(realGetItem, this, arguments);
        if (typeof value === "string") {
          report("source", this === session ? "sessionStorage" : "localStorage", value, true);
        }
        return value;
      };
      define(Storage.prototype, "getItem", d4);
    } catch (e) {}

    // Holding the canary, whether or not the page has read them: the parts of
    // the address cannot be watched, so all sources are looked at when the
    // document starts, when it has loaded and when its address changes.
    var storageKey = Storage.prototype.key;
    var storageLength = getOwn(Storage.prototype, "length").get;
    function held(name, read) {
      try {
        var value = read();
        if (typeof value === "string") { report("source", name, value, false); }
      } catch (e) {}
    }
    function look() {
      polluted();
      held("location.search", function () { return location.search; });
      held("location.hash", function () { return location.hash; });
      held("location.pathname", function () { return location.pathname; });
      held("document.referrer", function () { return apply(realReferrer, document, []); });
      held("document.cookie", function () { return apply(realCookie, document, []); });
      held("window.name", function () { return apply(realName, window, []); });
      var areas = [["localStorage", local], ["sessionStorage", session]];
      for (var a = 0; a < areas.length; a++) {
        try {
          var area = areas[a][1];
          var count = apply(storageLength, area, []);
          for (var k = 0; k < count && k < 200; k++) {
            var key = apply(storageKey, area, [k]);
            var value = apply(realGetItem, area, [key]);
            if (typeof key === "string") { report("source", areas[a][0], key, false); }
            if (typeof value === "string") { report("source", areas[a][0], value, false); }
          }
        } catch (e) {}
      }
    }
    // --- Client-side prototype pollution. ---
    // A page that copies a part of its address into an object, key by key,
    // can be made to write to the object every other object inherits from.
    // The sign is a new property there with the canary in its name or
    // value. It is looked for when the sources are, and a few times after
    // the document's start: there is no call to watch.
    var rootNames = Object.getOwnPropertyNames;
    var root = Object.prototype;
    var rootKnown = create(null);
    function polluted() {
      try {
        var names = rootNames(root);
        for (var n = 0; n < names.length; n++) {
          var name = names[n];
          if (rootKnown[name] === 1) { continue; }
          rootKnown[name] = 1;
          var d = getOwn(root, name);
          var value = d && typeof d.value === "string" ? d.value : "";
          // What a gadget run put there itself is not the page's doing.
          if (has(value, CANARY + "%GADGET%")) { continue; }
          if (typeof name === "string" && (has(name, CANARY) || has(value, CANARY))) {
            report("pollution", "Object.prototype", name + "=" + value, false);
          }
        }
      } catch (e) {}
    }
    try {
      // What is there at the start is the browser's own.
      var first = rootNames(root);
      for (var f = 0; f < first.length; f++) { rootKnown[first[f]] = 1; }
      var again = [0, 300, 1500];
      for (var t = 0; t < again.length; t++) { apply(realTimeout, window, [polluted, again[t]]); }
      // Later, a page writes there when something happens to it: the user
      // does something, or a message comes. One look shortly after such an
      // event, however many come together; nothing runs while a page rests.
      var waiting = false;
      var soon = function () {
        if (waiting) { return; }
        waiting = true;
        apply(realTimeout, window, [function () { waiting = false; polluted(); }, 50]);
      };
      var stirs = ["click", "submit", "change", "keyup", "message"];
      for (var e = 0; e < stirs.length; e++) { apply(listen, window, [stirs[e], soon, true]); }
    } catch (e) {}

    look();
    var events = ["DOMContentLoaded", "load", "hashchange", "popstate"];
    for (var v = 0; v < events.length; v++) {
      try { apply(listen, window, [events[v], look, true]); } catch (e) {}
    }
  }
})();
//# sourceURL=webprobe-dom-invader.js
