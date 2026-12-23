// The `pm` object a collection script sees, over one host function. Runs once
// in each fresh context, before the script; keep it small, since every script
// pays for it. Our own code: it follows what Postman documents, in part.
(function (hostCall) {
"use strict";
// The line of a failure is in its outermost frame.
Error.stackTraceLimit = 100;
const { parse, stringify } = JSON;
const host = (op, ...args) => {
  const answer = parse(hostCall(op, stringify(args)));
  if ("err" in answer) throw new Error(answer.err);
  return answer.ok;
};
const named = (name) => class extends Error {
  constructor(message) { super(message); this.name = name; }
};
const AssertionError = named("AssertionError");
// Something Postman has and WebProbe does not: a test that meets it is
// reported as not run rather than as failed.
const NotOffered = named("NotOffered");
// Ends a script that has called pm.execution.skipRequest.
const SkipRequest = named("SkipRequest");
const notOffered = (what) => { throw new NotOffered(what + " is not supported"); };

// An object whose unknown members are an error with a name, not undefined.
const offer = (path, members) => new Proxy(members, {
  get(target, key) {
    if (key in target || typeof key === "symbol" || key === "then" || key === "toJSON") return target[key];
    return notOffered(path + "." + key);
  },
  set(_, key) { return notOffered("setting " + path + "." + String(key)); },
});

// A value as a variable or a header holds it: text as it is, nothing as "",
// data as JSON.
const text = (v) => {
  if (v === undefined || v === null) return "";
  if (typeof v !== "object") return String(v);
  return Array.isArray(v) || v.toString === Object.prototype.toString || !v.toString ? stringify(v) : String(v);
};
const plain = (v) => (v instanceof String || v instanceof Number || v instanceof Boolean ? v.valueOf() : v);
const show = (v) => {
  let s;
  try { s = stringify(v); } catch { /* it refers to itself */ }
  s = s === undefined ? String(v) : s;
  return s.length > 60 ? s.slice(0, 60) + "..." : s;
};
const same = (a, b) => {
  a = plain(a); b = plain(b);
  if (Object.is(a, b) || a === b) return true;
  if (typeof a !== "object" || typeof b !== "object" || !a || !b) return false;
  if (Object.getPrototypeOf(a) !== Object.getPrototypeOf(b)) return false;
  if (a instanceof Date) return +a === +b;
  if (a instanceof RegExp) return String(a) === String(b);
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every((k) => Object.hasOwn(b, k) && same(a[k], b[k]));
};
const kind = (v) => (v === null ? "null" : Object.prototype.toString.call(v).slice(8, -1).toLowerCase());
const size = (v) => (v instanceof Map || v instanceof Set ? v.size : typeof v === "string" || Array.isArray(v) ? v.length : Object.keys(v ?? {}).length);
const number = (v) => (typeof v === "string" && !v.trim() || v === null || typeof v === "boolean" ? NaN : Number(v));
const includes = (all, part) => {
  if (Array.isArray(all)) return all.some((x) => same(x, part));
  if (all instanceof Set || all instanceof Map) return all.has(part);
  if (all && typeof all === "object") {
    return part && typeof part === "object" ? Object.keys(part).every((k) => same(all[k], part[k])) : text(part) in all;
  }
  return text(all).includes(text(part));
};
const at = (v, path) => path.split(/[.[\]]+/).filter(Boolean).reduce((o, k) => (o === undefined || o === null ? undefined : o[k]), v);
const pattern = (p) => {
  if (p instanceof RegExp) return p;
  const m = /^\/(.*)\/([a-z]*)$/s.exec(p);
  return m ? new RegExp(m[1], m[2]) : new RegExp(p);
};

// ---- a response, read when it is first asked for
const reader = (readParts, readBody) => {
  let parts, body, json;
  const r = {
    answer: () => (parts ??= readParts()),
    text: () => (body ??= readBody()),
    json: () => {
      if (json === undefined) {
        const t = r.text();
        try { json = parse(t); } catch (e) { throw new Error("the response is not JSON: " + e.message); }
      }
      return json;
    },
  };
  return r;
};
const main = reader(() => host("response"), () => host("response.body"));
const { answer } = main;
const find = (list, name) => list.find(([k]) => k.toLowerCase() === text(name).toLowerCase())?.[1];
const headerList = (path, list, more) => offer(path, {
  get: (name) => find(list(), name),
  has: (name) => find(list(), name) !== undefined,
  toObject: () => Object.fromEntries(list()),
  all: () => list().map(([key, value]) => ({ key, value })),
  each: (f) => list().forEach(([key, value]) => f({ key, value })),
  ...more,
});
// The reader behind each response object, for the assertions about it.
const readers = new WeakMap();
const responseOf = (path, r) => {
  const made = offer(path, {
    get code() { return r.answer().code; },
    get status() { return r.answer().status; },
    get responseSize() { return r.answer().size; },
    get responseTime() { return r.answer().time ?? notOffered(path + ".responseTime without a measured time"); },
    reason: () => r.answer().status,
    text: r.text,
    json: r.json,
    headers: headerList(path + ".headers", () => r.answer().headers),
    get to() { return expect(made); },
  });
  readers.set(made, r);
  return made;
};
const response = responseOf("pm.response", main);

// ---- pm.expect
const CHAIN = new Set("to be been is that which and has have with at of same but does still itself deep".split(" "));
const FLAGS = new Set(["nested", "own", "any", "all", "ordered"]);
const statusIs = (test, what) => [(r) => test(r.answer().code), "to be " + what];
const RESPONSE_IS = {
  ok: statusIs((c) => c >= 200 && c < 300, "a 2xx status"),
  success: statusIs((c) => c >= 200 && c < 300, "a 2xx status"),
  info: statusIs((c) => c >= 100 && c < 200, "a 1xx status"),
  redirection: statusIs((c) => c >= 300 && c < 400, "a 3xx status"),
  clientError: statusIs((c) => c >= 400 && c < 500, "a 4xx status"),
  serverError: statusIs((c) => c >= 500, "a 5xx status"),
  error: statusIs((c) => c >= 400, "an error status"),
  json: [(r) => { try { r.json(); return true; } catch { return false; } }, "to be a JSON body"],
};
for (const [name, code] of Object.entries({ accepted: 202, badRequest: 400, unauthorized: 401, forbidden: 403, notFound: 404, rateLimited: 429 })) {
  RESPONSE_IS[name] = statusIs((c) => c === code, "status " + code);
}
const IS = {
  true: [(v) => v === true, "to be true"],
  false: [(v) => v === false, "to be false"],
  null: [(v) => v === null, "to be null"],
  undefined: [(v) => v === undefined, "to be undefined"],
  NaN: [(v) => Number.isNaN(v), "to be NaN"],
  finite: [(v) => Number.isFinite(v), "to be a finite number"],
  exist: [(v) => v !== null && v !== undefined, "to exist"],
  ok: [(v) => !!v, "to be a truthy value"],
  empty: [(v) => v !== null && v !== undefined && size(v) === 0, "to be empty"],
};
IS.exists = IS.exist;
const RESPONSE_HAS = {
  status: ({ about }, want) => [
    typeof want === "number" ? about.answer().code === want : about.answer().status.toLowerCase() === text(want).toLowerCase(),
    "to have status " + show(want)],
  header: ({ about }, name, ...want) => {
    const got = find(about.answer().headers, name);
    return [want.length ? got === text(want[0]) : got !== undefined, "to have header " + show(name)];
  },
  body: ({ about }, ...want) => [
    !want.length ? about.text() !== "" : want[0] instanceof RegExp ? want[0].test(about.text()) : about.text() === text(want[0]),
    "to have the body"],
  jsonBody: ({ about }, ...want) => {
    let doc;
    try { doc = about.json(); } catch { return [false, "to have a JSON body"]; }
    const what = "to have a JSON body with " + show(want[0]);
    if (!want.length) return [true, what];
    if (typeof want[0] !== "string") return [includes(doc, want[0]), what];
    const got = at(doc, want[0]);
    return [want.length > 1 ? same(got, want[1]) : got !== undefined, what];
  },
};
const HAS = {
  equal: (s, want) => [same(s.value, want), "to equal " + show(want)],
  include: (s, want) => [includes(s.value, want), "to include " + show(want)],
  above: (s, n) => [number(s.value) > number(n), "to be above " + show(n)],
  below: (s, n) => [number(s.value) < number(n), "to be below " + show(n)],
  least: (s, n) => [number(s.value) >= number(n), "to be at least " + show(n)],
  most: (s, n) => [number(s.value) <= number(n), "to be at most " + show(n)],
  within: (s, a, b) => [number(s.value) >= a && number(s.value) <= b, "to be within " + a + ".." + b],
  closeTo: (s, n, by) => [Math.abs(number(s.value) - n) <= by, "to be within " + by + " of " + n],
  oneOf: (s, list) => [Array.isArray(list) && list.some((x) => (s.include ? includes(s.value, x) : same(s.value, x))), "to be one of " + show(list)],
  property: (s, name, ...want) => {
    const v = s.value;
    const got = v === null || v === undefined ? undefined : s.nested ? at(v, text(name)) : v[name];
    const there = got !== undefined || (Object(v) === v && !s.nested && name in v);
    return [want.length ? there && same(got, want[0]) : there, "to have property " + text(name), got];
  },
  a: (s, type) => [kind(plain(s.value)) === text(type).toLowerCase(), "to be a " + text(type).toLowerCase()],
  lengthOf: (s, n) => [size(plain(s.value)) === number(n), "to have length " + show(n)],
  match: (s, p) => [pattern(p).test(text(s.value)), "to match " + text(String(p))],
  string: (s, part) => [text(s.value).includes(part), "to contain the text " + show(part)],
  keys: (s, ...names) => {
    names = names.flat().map(String);
    const own = Object.keys(s.value ?? {});
    const has = (k) => own.includes(k);
    return [s.any ? names.some(has) : names.every(has) && (s.include || own.length === names.length), "to have keys " + show(names)];
  },
  members: (s, list) => {
    const v = Array.isArray(s.value) ? s.value : [];
    return [list.every((x) => includes(v, x)) && (s.include || v.length === list.length), "to have members " + show(list)];
  },
  satisfy: (s, f) => [!!f(s.value), "to satisfy the function"],
  instanceof: (s, c) => [s.value instanceof c, "to be an instance of " + c.name],
  throw: (s, want) => {
    try { s.value(); } catch (e) {
      const says = text(e && e.message);
      return [want === undefined || (typeof want === "function" ? e instanceof want : want instanceof RegExp ? want.test(says) : says.includes(want)), "to throw " + text(want && want.name || want)];
    }
    return [false, "to throw"];
  },
};
for (const [name, others] of Object.entries({
  equal: "equals eq eql eqls", include: "includes contain contains", above: "gt greaterThan", below: "lt lessThan",
  least: "gte", most: "lte", a: "an", lengthOf: "length", keys: "key", instanceof: "instanceOf", throw: "throws Throw", closeTo: "approximately",
})) for (const other of others.split(" ")) HAS[other] = HAS[name];

const judge = (s, [pass, what]) => {
  if (!!pass !== s.not) return;
  const value = s.about ? "the response (" + s.about.answer().code + ")" : show(s.value);
  throw new AssertionError((s.message ? s.message + ": " : "") + "expected " + value + (s.not ? " not " : " ") + what);
};
const chain = (s) => new Proxy({}, {
  get(_, key) {
    if (typeof key === "symbol" || key === "then" || key === "toJSON") return undefined;
    if (CHAIN.has(key)) return chain(s);
    if (key === "not") return chain({ ...s, not: !s.not });
    if (FLAGS.has(key)) return chain({ ...s, [key]: true });
    const { about } = s;
    const is = (about && Object.hasOwn(RESPONSE_IS, key) && RESPONSE_IS[key]) || (Object.hasOwn(IS, key) && IS[key]);
    if (is) { judge(s, [is[0](about ?? s.value), is[1]]); return chain(s); }
    const has = (about && Object.hasOwn(RESPONSE_HAS, key) && RESPONSE_HAS[key]) || (Object.hasOwn(HAS, key) && HAS[key]);
    if (!has) return notOffered("the assertion ." + key);
    const call = (...args) => {
      const result = has(s, ...args);
      judge(s, result);
      // What follows .property(name) is about that property.
      return chain(has === HAS.property && !s.not ? { ...s, value: result[2], about: undefined } : s);
    };
    // .length.above(1), .include.members([..]), .contain.keys(..)
    const on = has === HAS.lengthOf ? { ...s, value: size(plain(s.value)), about: undefined } : { ...s, include: s.include || has === HAS.include };
    return new Proxy(call, { get: (_, next) => chain(on)[next] });
  },
});
const expect = (value, message) => chain({ value, message, not: false, about: readers.get(value) });
expect.fail = (message) => { throw new AssertionError(text(message) || "expect.fail()"); };

// ---- pm.test
const failed = (id, e) => {
  if (e instanceof NotOffered) return host("test.end", id, "not run", e.message);
  host("test.end", id, "failed", e instanceof Error ? e.name + ": " + e.message : text(e));
};
const test = (name, body) => {
  const id = host("test.start", text(name));
  try {
    if (typeof body !== "function") notOffered("a test without a function");
    const wait = body.length ? new Promise((ok, no) => body((e) => (e ? no(e) : ok()))) : body();
    if (wait && typeof wait.then === "function") wait.then(() => host("test.end", id, "passed"), (e) => failed(id, e));
    else host("test.end", id, "passed");
  } catch (e) { failed(id, e); }
  return pm;
};
test.skip = (name) => { host("test.end", host("test.start", text(name)), "not run", "the script skips it"); return pm; };

// ---- variables: one set, whichever scope a script names
const scope = (path) => offer(path, {
  get: (name) => host("var.get", text(name)) ?? undefined,
  set: (name, value) => { host("var.set", text(name), text(value)); },
  unset: (name) => { host("var.unset", text(name)); },
  has: (name) => host("var.get", text(name)) !== null,
  replaceIn: (t) => host("var.resolve", text(t)),
  toObject: () => host("var.all"),
});

// ---- the request
const sent = () => host("request");
// Text with members: it joins, measures and searches as text does.
const richText = (path, value, members) => {
  const s = new String(value);
  for (const [name, get] of Object.entries(members)) {
    Object.defineProperty(s, name, { get, set: () => notOffered("setting " + path + "." + name) });
  }
  return s;
};
const setHeader = (header, value) => {
  let name = header;
  if (header && typeof header === "object") { name = header.key; value = header.value; }
  else if (value === undefined) {
    const i = text(header).indexOf(":");
    name = i < 0 ? header : text(header).slice(0, i).trim();
    value = i < 0 ? "" : text(header).slice(i + 1).trim();
  }
  if (text(name)) host("header.set", text(name), text(value));
};
const removeHeader = (name) => { host("header.remove", text(name)); };
const query = (url) => (url.includes("?") ? url.slice(url.indexOf("?") + 1) : "");
const request = offer("pm.request", {
  get method() { return sent().method; },
  get url() {
    const { url, headers } = sent();
    return richText("pm.request.url", url, {
      getHost: () => () => (find(headers, "host") ?? "").replace(/:\d+$/, ""),
      getPath: () => () => url.split("?")[0],
      getPathWithQuery: () => () => url,
      getQueryString: () => () => query(url),
    });
  },
  get body() {
    const raw = sent().body;
    return richText("pm.request.body", raw, { raw: () => raw, mode: () => "raw" });
  },
  headers: headerList("pm.request.headers", () => sent().headers, { add: setHeader, upsert: setHeader, remove: removeHeader }),
  addHeader: setHeader,
  removeHeader,
});

// ---- pm.sendRequest: asked for now, sent when the script's own code has run
const asked = new Map();
const headerPairs = (list) => {
  if (!list) return [];
  if (typeof list === "string") list = list.split("\n").filter((l) => l.trim());
  if (!Array.isArray(list)) return Object.entries(list).map(([k, v]) => [k, text(v)]);
  return list.filter((h) => !h.disabled).map((h) => {
    if (typeof h !== "string") return [text(h.key), text(h.value)];
    const i = h.indexOf(":");
    return [h.slice(0, i).trim(), h.slice(i + 1).trim()];
  });
};
const FORM = "application/x-www-form-urlencoded";
const requestBody = (b) => {
  if (b === undefined || b === null || typeof b === "string") return [text(b)];
  switch (b.mode) {
    case undefined: case "raw": return [text(b.mode ? b.raw : b), b.options?.raw?.language === "json" ? "application/json" : undefined];
    case "urlencoded": {
      const pairs = typeof b.urlencoded === "string" ? null : headerPairs(b.urlencoded);
      return [pairs ? pairs.map((p) => p.map(encodeURIComponent).join("=")).join("&") : b.urlencoded, FORM];
    }
    default: return notOffered("pm.sendRequest with a " + b.mode + " body");
  }
};
const sendRequest = (what, done) => {
  const r = typeof what === "string" || what instanceof String ? { url: String(what) } : what;
  const url = typeof r.url === "object" && r.url && "raw" in r.url ? r.url.raw : r.url;
  const headers = headerPairs(r.header ?? r.headers);
  const [body, type] = requestBody(r.body);
  if (type && find(headers, "content-type") === undefined) headers.push(["Content-Type", type]);
  const id = host("send", text(r.method), text(url), headers, body);
  return new Promise((ok, no) => {
    asked.set(id, (error, answer) => {
      if (!done) return error ? no(error) : ok(answer);
      ok(answer);
      done(error, answer);
    });
  });
};
// Called with each answer.
const deliver = (id, reply) => {
  const { err, parts, body } = parse(reply);
  const take = asked.get(id);
  asked.delete(id);
  if (err !== undefined) take(new Error(err), undefined);
  else take(null, responseOf("response", reader(() => parts, () => body)));
};

// ---- hashes, encodings, tokens
const recode = (t, from, to) => host("bytes.to", host("bytes.from", text(t), from), to);
const digest = (op, algorithm, encoding, ...data) =>
  host("bytes.to", host(op, text(algorithm).toLowerCase().replace("-", ""), ...data.map((d) => host("bytes.from", text(d), "utf8"))), encoding);
const crypt = offer("pm.crypto", {
  hash: (algorithm, data, encoding = "hex") => digest("hash", algorithm, encoding, data),
  hmac: (algorithm, key, data, encoding = "hex") => digest("hmac", algorithm, encoding, key, data),
  encode: (t, encoding) => recode(t, "utf8", encoding),
  decode: (t, encoding) => recode(t, encoding, "utf8"),
});
const token = offer("pm.jwt", {
  sign: (claims, secret, algorithm = "HS256") => host("jwt.sign", algorithm, text(secret), text(claims)),
  decode: (t) => {
    const [header, payload, signature] = text(t).split(".");
    const read = (part) => parse(recode(part, "base64url", "utf8"));
    return { header: read(header), payload: read(payload), signature };
  },
});
// The part of CryptoJS that signing scripts use.
class Bytes {
  constructor(hex) { this.hex = hex; }
  get sigBytes() { return this.hex.length / 2; }
  toString(encoding) { return (encoding ?? enc.Hex).stringify(this); }
}
const encoding = (name) => ({ parse: (t) => new Bytes(host("bytes.from", text(t), name)), stringify: (b) => host("bytes.to", b.hex, name) });
const enc = offer("CryptoJS.enc", { Hex: encoding("hex"), Base64: encoding("base64"), Base64url: encoding("base64url"), Utf8: encoding("utf8"), Latin1: encoding("latin1") });
const hexOf = (v) => (v instanceof Bytes ? v : enc.Utf8.parse(v)).hex;
const cryptoJs = { enc };
for (const name of ["MD5", "SHA1", "SHA256", "SHA384", "SHA512"]) {
  cryptoJs[name] = (data) => new Bytes(host("hash", name.toLowerCase(), hexOf(data)));
  if (name !== "MD5") cryptoJs["Hmac" + name] = (data, key) => new Bytes(host("hmac", name.toLowerCase(), hexOf(key), hexOf(data)));
}
const CryptoJS = offer("CryptoJS", cryptoJs);

const setNextRequest = (name) => { host("next", name === null || name === undefined ? null : text(name)); };
const execution = offer("pm.execution", {
  setNextRequest,
  skipRequest: () => { host("skip"); throw new SkipRequest("the script skips the request"); },
});
const uuid = () => host("uuid");
const pm = offer("pm", {
  environment: scope("pm.environment"),
  variables: scope("pm.variables"),
  collectionVariables: scope("pm.collectionVariables"),
  globals: scope("pm.globals"),
  iterationData: scope("pm.iterationData"),
  request, sendRequest, test, expect, execution,
  get info() { return offer("pm.info", host("info")); },
  get response() { answer(); return response; },
  crypto: crypt, jwt: token, uuid,
  // Nothing here draws a script's page; that is no reason to end the script.
  visualizer: { set() { host("note", "pm.visualizer is not supported: nothing is drawn"); }, clear() {} },
});

const say = (level) => (...args) => {
  const line = args.map((a) => (typeof a === "string" ? a : a instanceof Error ? a.name + ": " + a.message : stringify(a) ?? String(a))).join(" ");
  host("console", level ? level + ": " + line : line);
};
const modules = { "crypto-js": () => CryptoJS, uuid: () => ({ v4: uuid }), chai: () => ({ expect }), atob: () => atob, btoa: () => btoa };
const atob = (t) => recode(t, "base64", "latin1");
const btoa = (t) => recode(String(t), "latin1", "base64");
const { get, set, unset } = pm.variables;
const tests = {};
Object.assign(globalThis, {
  pm, CryptoJS, tests, atob, btoa,
  crypto: offer("crypto", { randomUUID: uuid }),
  console: { log: say(""), info: say("info"), warn: say("warn"), error: say("error"), debug: say("debug") },
  postman: offer("postman", {
    setNextRequest, setEnvironmentVariable: set, setGlobalVariable: set, getEnvironmentVariable: get, getGlobalVariable: get,
    clearEnvironmentVariable: unset, clearGlobalVariable: unset, getResponseHeader: (name) => response.headers.get(name),
  }),
  require: (name) => (Object.hasOwn(modules, name) ? modules[name]() : notOffered('require("' + name + '")')),
});
for (const [name, get] of Object.entries({
  responseBody: main.text,
  responseTime: () => response.responseTime,
  responseCode: () => ({ code: answer().code, name: answer().status }),
  responseHeaders: () => Object.fromEntries(answer().headers),
})) Object.defineProperty(globalThis, name, { get, configurable: true });

// Called when the script has ended: `tests["name"] = passed` is how scripts
// recorded a test before pm.test.
const finish = () => {
  for (const [name, passed] of Object.entries(tests)) {
    host("test.end", host("test.start", name), passed ? "passed" : "failed", "AssertionError: it is " + show(passed));
  }
};
return { finish, deliver };
})
