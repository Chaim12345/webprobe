// WebProbe Clickbandit: the click recorder.
//
// Run this in the console of the page under test. It works in three steps:
//   1. Record: it notes where you click. With "Stop clicks from acting" on,
//      the page does not get the clicks.
//   2. Review: it shows the page in a frame under a decoy button, where you
//      set transparency, zoom and position, and step through the clicks.
//   3. Save: it writes one HTML file that needs nothing but the target page.
//
// For authorised testing only. Written for WebProbe; no outside code.
(function (options) {
  "use strict";
  if (window.__webprobeClickbandit) {
    return;
  }
  window.__webprobeClickbandit = true;

  var ALLOW_FLAGS = [
    "allow-forms",
    "allow-scripts",
    "allow-same-origin",
    "allow-popups",
    "allow-modals",
  ];
  var state = {
    block: options.block !== false,
    sandbox: options.sandbox === true,
    allow: (options.allow || []).filter(function (flag) {
      return ALLOW_FLAGS.indexOf(flag) >= 0;
    }),
    clicks: [],
    // Why another site cannot frame this page; empty when it can, null
    // while that is not known.
    framing: null,
  };

  // Styles are set one property at a time: a page's content security policy
  // can refuse style elements and style attributes, but not this.
  function css(el, styles) {
    for (var name in styles) {
      el.style[name] = styles[name];
    }
    return el;
  }

  function make(tag, styles, text) {
    var el = document.createElement(tag);
    if (styles) {
      css(el, styles);
    }
    if (text !== undefined) {
      el.textContent = text;
    }
    return el;
  }

  var BAR = {
    all: "initial",
    position: "fixed",
    zIndex: "2147483647",
    right: "8px",
    background: "#20242b",
    color: "#f2f2f2",
    font: "13px/1.4 system-ui, sans-serif",
    padding: "8px 10px",
    borderRadius: "6px",
    boxShadow: "0 2px 10px rgba(0,0,0,0.45)",
    maxWidth: "360px",
  };
  var BUTTON = {
    font: "13px system-ui, sans-serif",
    margin: "4px 6px 0 0",
    padding: "3px 9px",
    color: "#f2f2f2",
    background: "#3b4452",
    border: "1px solid #6b7686",
    borderRadius: "4px",
    cursor: "pointer",
  };

  function button(text, action) {
    var el = make("button", BUTTON, text);
    el.type = "button";
    el.addEventListener("click", action);
    return el;
  }

  function tick(text, on, changed) {
    var label = make("label", { display: "block", margin: "2px 0", color: "#f2f2f2" });
    var box = make("input", { margin: "0 6px 0 0", verticalAlign: "middle" });
    box.type = "checkbox";
    box.checked = on;
    box.addEventListener("change", function () {
      changed(box.checked);
    });
    label.appendChild(box);
    label.appendChild(document.createTextNode(text));
    return label;
  }

  // ---- Can another site frame this page? -------------------------------

  // The rule a browser follows: a frame-ancestors directive decides alone;
  // without one, X-Frame-Options does. Gives "" when any site may frame the
  // page, and the reason when not.
  function framingReason(frameOptions, policies) {
    var reasons = [];
    var decided = false;
    policies.forEach(function (policy) {
      policy.split(";").forEach(function (directive) {
        var words = directive.trim().split(/\s+/);
        if (words[0].toLowerCase() !== "frame-ancestors") {
          return;
        }
        decided = true;
        var sources = words.slice(1);
        var open = sources.some(function (source) {
          return source === "*" || /^https?:$/i.test(source);
        });
        if (!open) {
          reasons.push("Content-Security-Policy: frame-ancestors " + (sources.join(" ") || "'none'"));
        }
      });
    });
    if (!decided && frameOptions) {
      frameOptions.split(",").forEach(function (value) {
        var word = value.trim().toLowerCase();
        if (word === "deny" || word === "sameorigin") {
          reasons.push("X-Frame-Options: " + value.trim());
        }
      });
    }
    return reasons.join("; ");
  }

  // One GET of this page's own address, to read the headers it comes with.
  function checkFraming(done) {
    if (!window.fetch) {
      done();
      return;
    }
    fetch(location.href, { credentials: "same-origin", cache: "no-store" })
      .then(function (response) {
        var policy = response.headers.get("content-security-policy");
        state.framing = framingReason(
          response.headers.get("x-frame-options") || "",
          // Several policy headers arrive joined with commas.
          policy ? policy.split(",") : []
        );
        done();
      })
      .catch(function () {
        done();
      });
  }

  function framingText() {
    if (state.framing === null) {
      return "";
    }
    if (state.framing === "") {
      return "This page's headers let other sites frame it.";
    }
    return (
      "Another site cannot frame this page (" +
      state.framing +
      "). The saved page will show an empty frame in a browser that follows this."
    );
  }

  // ---- Step 1: record ---------------------------------------------------

  var outer = make("div", { all: "initial" });
  // A shadow tree keeps the page's own styles off the bar.
  var shell = outer.attachShadow ? outer.attachShadow({ mode: "open" }) : outer;
  var host = make("div", BAR);
  css(host, { top: "8px" });
  shell.appendChild(host);
  var title = make("div", { fontWeight: "bold", marginBottom: "4px" });
  var warning = make("div", { color: "#ffcf70", margin: "4px 0" });
  host.appendChild(title);
  host.appendChild(
    tick("Stop clicks from acting on the page", state.block, function (on) {
      state.block = on;
    })
  );
  host.appendChild(
    tick("Sandbox the frame (stops frame-busting scripts)", state.sandbox, function (on) {
      state.sandbox = on;
      if (on && state.allow.length === 0) {
        state.allow = ["allow-forms", "allow-scripts", "allow-same-origin"];
      }
    })
  );
  host.appendChild(warning);
  host.appendChild(
    button("Undo last", function () {
      state.clicks.pop();
      count();
    })
  );
  var finish = button("Finish", review);
  host.appendChild(finish);
  host.appendChild(button("Cancel", cancel));

  function count() {
    var n = state.clicks.length;
    title.textContent =
      "WebProbe Clickbandit: " + n + (n === 1 ? " click" : " clicks") + " recorded";
    finish.disabled = n === 0;
    finish.style.opacity = n === 0 ? "0.5" : "1";
  }

  function ours(event) {
    var path = event.composedPath ? event.composedPath() : [];
    return path.indexOf(outer) >= 0;
  }

  var HELD_BACK = [
    "click",
    "dblclick",
    "auxclick",
    "mousedown",
    "mouseup",
    "pointerdown",
    "pointerup",
    "touchstart",
    "touchend",
    "submit",
  ];

  function onEvent(event) {
    if (ours(event)) {
      return;
    }
    if (event.type === "click") {
      state.clicks.push({
        // Where in the window the click was, and how far the page was
        // scrolled down at that time.
        x: Math.round(event.clientX),
        y: Math.round(event.clientY),
        sy: Math.round(window.scrollY),
      });
      count();
    }
    if (state.block) {
      event.preventDefault();
      event.stopImmediatePropagation();
    }
  }

  function listen(on) {
    HELD_BACK.forEach(function (type) {
      if (on) {
        window.addEventListener(type, onEvent, true);
      } else {
        window.removeEventListener(type, onEvent, true);
      }
    });
  }

  function cancel() {
    listen(false);
    outer.remove();
    window.__webprobeClickbandit = false;
  }

  // ---- The page that is saved ------------------------------------------

  // Builds the proof of concept inside `root`. The saved file holds this
  // function's own text, so it must use nothing from outside itself.
  function poc(cfg, root) {
    var doc = root.ownerDocument;
    var win = doc.defaultView;
    var step = 0;
    function css(el, styles) {
      for (var name in styles) {
        el.style[name] = styles[name];
      }
      return el;
    }
    var stage = css(doc.createElement("div"), { position: "relative", overflow: "hidden" });
    var decoy = css(doc.createElement("div"), {
      position: "absolute",
      zIndex: "1",
      transform: "translate(-50%, -50%)",
      padding: "10px 18px",
      background: "#2b6cb0",
      color: "#ffffff",
      font: "bold 16px system-ui, sans-serif",
      borderRadius: "4px",
      whiteSpace: "nowrap",
      pointerEvents: "none",
    });
    var done = css(doc.createElement("div"), {
      position: "absolute",
      zIndex: "1",
      left: "16px",
      top: "16px",
      padding: "10px 14px",
      background: "#1f6f3f",
      color: "#ffffff",
      font: "bold 16px system-ui, sans-serif",
      borderRadius: "4px",
      display: "none",
    });
    // Takes the keyboard focus back from the frame, so that the next click
    // in the frame is noticed too.
    var catcher = css(doc.createElement("button"), {
      position: "fixed",
      left: "0",
      top: "0",
      width: "1px",
      height: "1px",
      opacity: "0",
      border: "0",
      padding: "0",
    });
    catcher.setAttribute("aria-hidden", "true");
    catcher.tabIndex = -1;
    var frame = doc.createElement("iframe");
    function load() {
      if (cfg.sandbox) {
        frame.setAttribute("sandbox", cfg.allow.join(" "));
      } else {
        frame.removeAttribute("sandbox");
      }
      frame.setAttribute("scrolling", "no");
      frame.src = cfg.url;
    }
    function place() {
      var last = cfg.clicks.length - 1;
      var click = cfg.clicks[Math.min(step, last)];
      var zoom = cfg.zoom;
      var over = step > last;
      css(stage, { width: cfg.viewW * zoom + "px", height: cfg.viewH * zoom + "px" });
      css(frame, {
        position: "absolute",
        zIndex: "2",
        border: "0",
        left: "0",
        top: -click.sy * zoom + "px",
        width: cfg.viewW + "px",
        height: cfg.frameH + "px",
        transform: "scale(" + zoom + ")",
        transformOrigin: "0 0",
        opacity: String(cfg.opacity),
        pointerEvents: over ? "none" : "auto",
      });
      decoy.textContent = cfg.text;
      css(decoy, {
        left: click.x * zoom + cfg.dx + "px",
        top: click.y * zoom + cfg.dy + "px",
        display: over ? "none" : "block",
      });
      done.textContent =
        "Clickjacking proof of concept: " +
        (last === 0 ? "the click was made." : "all " + (last + 1) + " clicks were made.");
      done.style.display = over ? "block" : "none";
      if (cfg.onStep) {
        cfg.onStep(step);
      }
    }
    // A click inside the frame cannot be seen from here. What can be seen
    // is that the frame took the focus from this window.
    win.addEventListener("blur", function () {
      win.setTimeout(function () {
        if (doc.activeElement !== frame || step >= cfg.clicks.length) {
          return;
        }
        // Wait for the mouse button to come up before anything moves, or
        // the frame's page does not count it as a click.
        win.setTimeout(function () {
          step += 1;
          place();
          catcher.focus();
          win.focus();
        }, 300);
      }, 0);
    });
    load();
    stage.appendChild(decoy);
    stage.appendChild(done);
    stage.appendChild(frame);
    root.appendChild(catcher);
    root.appendChild(stage);
    place();
    return {
      place: place,
      load: load,
      go: function (to) {
        step = Math.max(0, Math.min(to, cfg.clicks.length));
        place();
      },
      step: function () {
        return step;
      },
    };
  }

  function savedPage(cfg) {
    var json = JSON.stringify(cfg).replace(/</g, "\\u003c");
    return (
      "<!doctype html>\n" +
      "<!-- Clickjacking proof of concept, made with WebProbe Clickbandit. " +
      "For authorised testing only. -->\n" +
      '<html><head><meta charset="utf-8">' +
      "<title>Clickjacking proof of concept</title></head>\n" +
      '<body style="margin:0;background:#ffffff">\n<script>\n(' +
      poc.toString() +
      ")(" +
      json +
      ", document.body);\n</" +
      "script>\n</body></html>\n"
    );
  }

  // ---- Step 2: review ---------------------------------------------------

  function review() {
    if (state.clicks.length === 0) {
      return;
    }
    listen(false);
    var root = document.documentElement;
    var scrolled = state.clicks.some(function (click) {
      return click.sy > 0;
    });
    var cfg = {
      url: location.href,
      viewW: root.clientWidth,
      viewH: root.clientHeight,
      // A frame cannot be scrolled from outside. When a click was made
      // lower down, the frame is as tall as the page and is moved up.
      frameH: scrolled ? Math.max(root.scrollHeight, root.clientHeight) : root.clientHeight,
      clicks: state.clicks,
      sandbox: state.sandbox,
      allow: state.allow,
      opacity: 0.5,
      zoom: 1,
      dx: 0,
      dy: 0,
      text: "Click",
    };

    // The page gives way to the review.
    while (root.firstChild) {
      root.removeChild(root.firstChild);
    }
    if (document.adoptedStyleSheets) {
      document.adoptedStyleSheets = [];
    }
    root.appendChild(document.createElement("head"));
    var body = css(document.createElement("body"), { margin: "0", background: "#ffffff" });
    root.appendChild(body);
    document.title = "WebProbe Clickbandit: review";

    var panel = make("div", BAR);
    css(panel, { bottom: "8px" });
    var where = make("div", { fontWeight: "bold" });
    cfg.onStep = function (step) {
      var n = cfg.clicks.length;
      where.textContent =
        step >= n ? "Review: all " + n + " clicks made" : "Review: click " + (step + 1) + " of " + n;
    };
    panel.appendChild(where);
    var built = poc(cfg, body);

    function row(text) {
      var line = make("div", { margin: "4px 0", color: "#f2f2f2" });
      line.appendChild(make("span", { marginRight: "6px" }, text));
      panel.appendChild(line);
      return line;
    }

    var seeThrough = make("input", { verticalAlign: "middle", width: "150px" });
    seeThrough.type = "range";
    seeThrough.min = "0";
    seeThrough.max = "100";
    seeThrough.value = "50";
    var seeThroughText = make("span", { marginLeft: "6px" }, "50%");
    seeThrough.addEventListener("input", function () {
      cfg.opacity = (100 - Number(seeThrough.value)) / 100;
      // A frame that cannot be seen at all is left out by some browsers.
      if (cfg.opacity < 0.0001) {
        cfg.opacity = 0.0001;
      }
      seeThroughText.textContent = seeThrough.value + "%";
      built.place();
    });
    var line = row("Transparency of the target");
    line.appendChild(seeThrough);
    line.appendChild(seeThroughText);

    var zoomText = make("span", { margin: "0 6px" }, "100%");
    function zoomBy(change) {
      cfg.zoom = Math.max(0.2, Math.min(3, Math.round((cfg.zoom + change) * 10) / 10));
      zoomText.textContent = Math.round(cfg.zoom * 100) + "%";
      built.place();
    }
    line = row("Zoom");
    line.appendChild(
      button("\u2212", function () {
        zoomBy(-0.1);
      })
    );
    line.appendChild(zoomText);
    line.appendChild(
      button("+", function () {
        zoomBy(0.1);
      })
    );

    var offset = make("span", { margin: "0 6px" }, "0, 0");
    function move(dx, dy) {
      cfg.dx += dx;
      cfg.dy += dy;
      offset.textContent = cfg.dx + ", " + cfg.dy;
      built.place();
    }
    line = row("Decoy position");
    [
      ["\u2190", -1, 0],
      ["\u2191", 0, -1],
      ["\u2193", 0, 1],
      ["\u2192", 1, 0],
    ].forEach(function (arrow) {
      line.appendChild(
        button(arrow[0], function (event) {
          var far = event.shiftKey ? 10 : 1;
          move(arrow[1] * far, arrow[2] * far);
        })
      );
    });
    line.appendChild(offset);
    panel.appendChild(
      make(
        "div",
        { color: "#b9c0ca", fontSize: "12px" },
        "The arrow keys move it too; with Shift, ten times as far."
      )
    );

    var decoyText = make("input", {
      font: "13px system-ui, sans-serif",
      width: "150px",
      color: "#111111",
      background: "#ffffff",
      border: "1px solid #6b7686",
    });
    decoyText.type = "text";
    decoyText.value = cfg.text;
    decoyText.addEventListener("input", function () {
      cfg.text = decoyText.value;
      built.place();
    });
    row("Decoy text").appendChild(decoyText);

    line = row("Clicks");
    line.appendChild(
      button("Previous", function () {
        built.go(built.step() - 1);
      })
    );
    line.appendChild(
      button("Next", function () {
        built.go(built.step() + 1);
      })
    );
    line.appendChild(
      button("Start again", function () {
        built.load();
        built.go(0);
      })
    );

    var flags = make("div", { marginLeft: "18px" });
    function showFlags() {
      flags.style.display = cfg.sandbox ? "block" : "none";
    }
    panel.appendChild(
      tick("Sandbox the frame", cfg.sandbox, function (on) {
        cfg.sandbox = on;
        if (on && cfg.allow.length === 0) {
          cfg.allow = ["allow-forms", "allow-scripts", "allow-same-origin"];
          while (flags.firstChild) {
            flags.removeChild(flags.firstChild);
          }
          addFlags();
        }
        showFlags();
        built.load();
      })
    );
    function addFlags() {
      ALLOW_FLAGS.forEach(function (flag) {
        flags.appendChild(
          tick(flag, cfg.allow.indexOf(flag) >= 0, function (on) {
            cfg.allow = ALLOW_FLAGS.filter(function (other) {
              return other === flag ? on : cfg.allow.indexOf(other) >= 0;
            });
            built.load();
          })
        );
      });
    }
    addFlags();
    showFlags();
    panel.appendChild(flags);

    var note = make("div", { color: "#ffcf70", margin: "4px 0" }, framingText());
    panel.appendChild(note);

    panel.appendChild(
      button("Save as HTML", function () {
        var kept = {};
        for (var key in cfg) {
          if (key !== "onStep") {
            kept[key] = cfg[key];
          }
        }
        var link = document.createElement("a");
        link.href = URL.createObjectURL(new Blob([savedPage(kept)], { type: "text/html" }));
        link.download = "clickjacking-poc.html";
        body.appendChild(link);
        link.click();
        link.remove();
      })
    );
    var atTop = false;
    panel.appendChild(
      button("Move this panel", function () {
        atTop = !atTop;
        css(panel, { top: atTop ? "8px" : "auto", bottom: atTop ? "auto" : "8px" });
      })
    );
    // A frame-busting script in the page tries to leave the review. The
    // browser then asks first, and the answer "stay" keeps the review.
    function askBeforeLeaving(event) {
      event.preventDefault();
      event.returnValue = "";
    }
    window.addEventListener("beforeunload", askBeforeLeaving);
    panel.appendChild(
      button("Close", function () {
        window.removeEventListener("beforeunload", askBeforeLeaving);
        location.reload();
      })
    );
    body.appendChild(panel);

    document.addEventListener("keydown", function (event) {
      if (event.target === decoyText) {
        return;
      }
      var far = event.shiftKey ? 10 : 1;
      var moves = {
        ArrowLeft: [-far, 0],
        ArrowRight: [far, 0],
        ArrowUp: [0, -far],
        ArrowDown: [0, far],
      };
      var by = moves[event.key];
      if (by) {
        event.preventDefault();
        move(by[0], by[1]);
      }
    });
  }

  listen(true);
  count();
  (document.body || document.documentElement).appendChild(outer);
  checkFraming(function () {
    warning.textContent = state.framing ? framingText() : "";
  });
})(__WEBPROBE_CLICKBANDIT_OPTIONS__);
