// Legacy.java: the old burp.* extension API (IBurpExtender and friends) over
// the bridge's Montoya objects, for extensions that implement it (Turbo
// Intruder, Param Miner, Smuggler, InQL ship both entry points; Backslash
// ships only the old one).
//
// Nothing here is compiled against Burp's legacy interfaces. They are
// looked up by name in the extension's class loader (the interfaces the
// extension itself links against: its own copies when it bundles them,
// else the ones on the sidecar class path from the user-supplied Burp jar)
// and every legacy object is a java.lang.reflect.Proxy over them, built with
// the same Api.Obj tables the Montoya objects use. A legacy method with no
// entry in a table fails loudly (and once, in the extension's error output)
// instead of returning null.
//
// Entry order follows what real Burp does with a class that implements both
// entries (see docs/specs/legacy-shim-probe.md): one instance,
// registerExtenderCallbacks first, then initialize(MontoyaApi), both on the
// same thread. A failure of one entry does not stop the other.
//
// Slice 1 bridges: the callbacks object (output, name, settings, http,
// scope, extension state), helpers, IHttpListener, IContextMenuFactory and
// IExtensionStateListener. IScannerCheck registrations are accepted and
// logged as not yet run (slice 2).

import burp.api.montoya.core.Annotations;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.ScanCheck;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;

import java.awt.Component;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

final class Legacy {
    private Legacy() {}

    private static final java.nio.charset.Charset L1 = StandardCharsets.ISO_8859_1;

    /**
     * IExtensionHelpers.urlEncode as observed in Burp 2026.7.3 (#894): a
     * byte-level encoder that turns a space into '+' and only
     * '#', '%', '&', '+', ':', ';', '=', '?' and '@' into lowercase %hh; every
     * other byte, control and high bytes included, passes through. The String
     * form takes each char's low byte, as Burp does (U+20AC becomes 0xAC).
     * Montoya's urlUtils().encode is java.net.URLEncoder; this is not.
     */
    static byte[] legacyUrlEncode(byte[] in) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream(in.length + 8);
        for (byte b : in) {
            int c = b & 0xff;
            if (c == ' ') {
                out.write('+');
            } else if ("#%&+:;=?@".indexOf(c) >= 0) {
                out.write('%');
                out.write(Character.forDigit(c >> 4, 16));
                out.write(Character.forDigit(c & 0xf, 16));
            } else {
                out.write(c);
            }
        }
        return out.toByteArray();
    }

    /** Each char's low byte: Burp's String-to-bytes for the legacy helpers. */
    static byte[] lowBytes(String s) {
        byte[] b = new byte[s.length()];
        for (int i = 0; i < s.length(); i++) b[i] = (byte) s.charAt(i);
        return b;
    }

    /** The extension's class loader; set by discovery. */
    static volatile ClassLoader loader;

    static final List<Object> STATE_LISTENERS = new CopyOnWriteArrayList<>();
    static final List<Object> HTTP_LISTENERS = new CopyOnWriteArrayList<>();
    static final List<Object> MENU_FACTORIES = new CopyOnWriteArrayList<>();
    static final List<Object> PROXY_LISTENERS = new CopyOnWriteArrayList<>();
    static final List<Object> SCANNER_CHECKS = new CopyOnWriteArrayList<>();
    /** The key of a hook registration: one legacy object may be registered
     *  for several hook types (a class implementing both IHttpListener and
     *  IScannerCheck), so the hook type is part of the key (#965, #966). */
    private record RegKey(String hook, Object legacy) {
        /** Identity, not the object's own equals and hashCode: two distinct
         *  extension objects that compare equal are two registrations. */
        @Override public boolean equals(Object o) {
            return o instanceof RegKey k && hook.equals(k.hook) && legacy == k.legacy;
        }

        @Override public int hashCode() {
            return 31 * hook.hashCode() + System.identityHashCode(legacy);
        }
    }

    /** Guarded by itself: install and dereg are atomic with each other, and so
     *  are the hook lists (HTTP_LISTENERS and the others) with them: the
     *  register and remove callbacks take this lock around the list change and
     *  the registration, so the lists and the registrations cannot disagree
     *  when calls overlap. A registration that removes itself from inside the
     *  extension code the registration runs (getProcessorName) is not applied
     *  (the handle does not exist yet). */
    private static final java.util.Map<RegKey, Object> REGISTRATIONS = new java.util.HashMap<>();

    /** Registers `legacy` for `hook` once: the registration is made and
     *  stored under one lock, so a removal cannot slip in between and a second
     *  call for the same (hook, object) is a no-op. False when it was already
     *  registered. */
    private static boolean install(String hook, Object legacy, java.util.function.Supplier<Object> register) {
        synchronized (REGISTRATIONS) {
            RegKey key = new RegKey(hook, legacy);
            if (REGISTRATIONS.containsKey(key)) return false;
            REGISTRATIONS.put(key, register.get());
            return true;
        }
    }

    // ------------------------------------------------------------ lookup

    /** The old entry interface the shim looks for in the extension's own
     *  classloader, and the method it calls. Production uses these exact
     *  names (a test asserts them). The only override is the sidecar JVM
     *  system property below, set by the sidecar launcher's tests so a
     *  stand-in with a neutral shape can prove entry order without a Burp
     *  jar. An extension running in this JVM could set that property itself;
     *  the effect is only which interface name is looked up in that
     *  extension's own loader, so the risk is low. No env var, file or wire
     *  message can change it. */
    static final String ENTRY_INTERFACE_DEFAULT = "burp.IBurpExtender";
    static final String ENTRY_METHOD = "registerExtenderCallbacks";
    static final String ENTRY_INTERFACE = System.getProperty("webprobe.legacy.entry", ENTRY_INTERFACE_DEFAULT);

    static Class<?> cls(String name) {
        ClassLoader l = loader;
        if (l == null) return null;
        try { return Class.forName(name, false, l); } catch (ClassNotFoundException | LinkageError e) { return null; }
    }

    /** True when `ext` implements the old entry interface. */
    static boolean isLegacy(Object ext) {
        Class<?> c = cls(ENTRY_INTERFACE);
        return c != null && c.isInstance(ext);
    }

    /** The old-API entry class when the jar has one and it is not already
     *  among the Montoya extensions (Burp loads the class named
     *  burp.BurpExtender). */
    static Object findLegacyOnly(List<Object> known) throws Exception {
        Class<?> entry = cls(ENTRY_INTERFACE);
        Class<?> c = cls("burp.BurpExtender");
        if (entry == null || c == null || !entry.isAssignableFrom(c)) return null;
        for (Object k : known) if (k.getClass() == c) return null;
        return c.getDeclaredConstructor().newInstance();
    }

    static Object proxy(String iface, Api.Obj o) {
        Class<?> c = cls(iface);
        if (c == null) throw new IllegalStateException(iface + " is not available to the extension");
        return Proxy.newProxyInstance(c.getClassLoader(), new Class<?>[] { c }, new Api.Handler(o, c.getSimpleName()));
    }

    /** A constant (static final int/byte field) of a legacy interface. */
    static int constant(String iface, String field) {
        try {
            Object v = cls(iface).getField(field).get(null);
            return ((Number) v).intValue();
        } catch (Throwable t) {
            throw new IllegalStateException(iface + "." + field + " is not available", t);
        }
    }

    /** registerExtenderCallbacks(callbacks), failures unwrapped. */
    static void enter(Object ext) throws Throwable {
        Method m = null;
        for (Method c : cls(ENTRY_INTERFACE).getMethods()) {
            if (c.getName().equals(ENTRY_METHOD) && c.getParameterCount() == 1) m = c;
        }
        if (m == null) throw new IllegalStateException(ENTRY_INTERFACE + " has no one-argument " + ENTRY_METHOD);
        // The real callbacks object only goes to the real interface's
        // parameter type; a stand-in entry gets null.
        Class<?> real = cls("burp.IBurpExtenderCallbacks");
        Object arg = real != null && m.getParameterTypes()[0] == real ? callbacks() : null;
        m.setAccessible(true); // a stand-in interface need not be public
        try {
            m.invoke(ext, arg);
        } catch (InvocationTargetException e) {
            throw e.getCause();
        }
    }

    private static Object callbacksObject;

    static synchronized Object callbacks() {
        if (callbacksObject != null) return callbacksObject;
        Api.Obj o = Api.obj();
        o.on("setExtensionName", a -> { Bridge.setName(String.valueOf(a[0])); return null; })
         .on("getHelpers", a -> helpers())
         .on("getStdout", a -> Logs.OUT)
         .on("getStderr", a -> Logs.ERR)
         .on("printOutput", a -> { Logs.output(String.valueOf(a[0])); return null; })
         .on("printError", a -> { Logs.error(String.valueOf(a[0])); return null; })
         .on("registerExtensionStateListener", a -> { synchronized (REGISTRATIONS) { addUnique(STATE_LISTENERS, a[0]); registerState(a[0]); } return null; })
         .on("getExtensionStateListeners", a -> new ArrayList<>(STATE_LISTENERS))
         .on("removeExtensionStateListener", a -> { synchronized (REGISTRATIONS) { removeIdentity(STATE_LISTENERS, a[0]); dereg("state", a[0]); } return null; })
         .on("registerIntruderPayloadProcessor", a -> { registerPayloadProcessor(a[0]); return null; })
         .on("removeIntruderPayloadProcessor", a -> { dereg("processor", a[0]); return null; })
         .on("registerHttpListener", a -> { synchronized (REGISTRATIONS) { addUnique(HTTP_LISTENERS, a[0]); registerHttp(a[0]); } return null; })
         .on("getHttpListeners", a -> new ArrayList<>(HTTP_LISTENERS))
         .on("removeHttpListener", a -> { synchronized (REGISTRATIONS) { removeIdentity(HTTP_LISTENERS, a[0]); dereg("http", a[0]); } return null; })
         .on("registerContextMenuFactory", a -> { synchronized (REGISTRATIONS) { addUnique(MENU_FACTORIES, a[0]); registerMenu(a[0]); } return null; })
         .on("getContextMenuFactories", a -> new ArrayList<>(MENU_FACTORIES))
         .on("removeContextMenuFactory", a -> { synchronized (REGISTRATIONS) { removeIdentity(MENU_FACTORIES, a[0]); dereg("menu", a[0]); } return null; })
         .on("registerScannerCheck", a -> { synchronized (REGISTRATIONS) { addUnique(SCANNER_CHECKS, a[0]); registerScanner(a[0]); } return null; })
         .on("registerProxyListener", a -> {
             synchronized (REGISTRATIONS) {
                 addUnique(PROXY_LISTENERS, a[0]);
                 registerProxyListener(a[0]);
             }
             return null;
         })
         .on("getProxyListeners", a -> new ArrayList<>(PROXY_LISTENERS))
         .on("removeProxyListener", a -> { synchronized (REGISTRATIONS) { removeIdentity(PROXY_LISTENERS, a[0]); dereg("proxy", a[0]); } return null; })
         .on("getScannerChecks", a -> new ArrayList<>(SCANNER_CHECKS))
         .on("removeScannerCheck", a -> { synchronized (REGISTRATIONS) { removeIdentity(SCANNER_CHECKS, a[0]); dereg("scanner", a[0]); } return null; })
         .on("addSuiteTab", a -> { registerSuiteTab(a[0]); return null; })
         .on("removeSuiteTab", a -> { dereg("tab", a[0]); return null; })
         .on("unloadExtension", a -> { Bridge.extension().unload(); return null; })
         .on("customizeUiComponent", a -> null)
         .on("getCommandLineArguments", a -> new String[0])
         .on("saveExtensionSetting", a -> {
             var prefs = Persist.preferences();
             if (a[1] == null) prefs.deleteString(String.valueOf(a[0])); else prefs.setString(String.valueOf(a[0]), String.valueOf(a[1]));
             return null;
         })
         .on("loadExtensionSetting", a -> Persist.preferences().getString(String.valueOf(a[0])))
         .on("getBurpVersion", a -> {
             var v = Bridge.burpSuite().version();
             return new String[] { v.name(), v.major(), v.minor() };
         })
         .on("getExtensionFilename", a -> Bridge.jarPath)
         .on("isExtensionBapp", a -> Bridge.extension().isBapp())
         .on("issueAlert", a -> { Wire.event("info", String.valueOf(a[0])); return null; })
         .on("getToolName", a -> toolName(((Number) a[0]).intValue()))
         .on("makeHttpRequest", 2, a -> send(a[0], (byte[]) a[1]))
         .on("makeHttpRequest", 3, a -> send(a[0], (byte[]) a[1]))
         .on("makeHttpRequest", 4, a -> responseBytes(send(a[0], a[1], a[2], (byte[]) a[3])))
         .on("makeHttpRequest", 5, a -> responseBytes(send(a[0], a[1], a[2], (byte[]) a[3])))
         .on("saveToTempFile", a -> {
             byte[] buf = (byte[]) a[0];
             return proxy("burp.ITempFile", Api.obj().on("getBuffer", x -> buf).on("delete", x -> null));
         })
         .on("saveBuffersToTempFiles", a -> {
             Msg src = unpack(a[0]);
             return proxy("burp.IHttpRequestResponsePersisted", messageTable(src).on("deleteTempFiles", x -> null));
         })
         .on("createMessageEditor", a -> messageEditor(a[0], Boolean.TRUE.equals(a[1])))
         .on("createTextEditor", a -> textEditor(true))
         .on("isInScope", a -> Engine.scope().isInScope(String.valueOf(a[0])))
         .on("includeInScope", a -> { Engine.scope().includeInScope(String.valueOf(a[0])); return null; })
         .on("excludeFromScope", a -> { Engine.scope().excludeFromScope(String.valueOf(a[0])); return null; })
         .on("getParameters", a -> {
             List<Object> ps = analyzeRequest(null, (byte[]) a[0]).params;
             String[][] out = new String[ps.size()][];
             for (int i = 0; i < out.length; i++) {
                 out[i] = new String[] { paramName(ps.get(i)), paramValue(ps.get(i)) };
             }
             return out;
         })
         .on("getHeaders", a -> headerLines((byte[]) a[0]).toArray(new String[0]))
         .on("saveConfigAsJson", a -> configJson((String[]) a[0]))
         .on("addScanIssue", a -> {
             // The old API's issue goes to the same sink as a Montoya extension's
             // siteMap().add(AuditIssue) (#1001).
             Engine.siteMap().add(auditIssue(a[0]));
             return null;
         })
         .on("doActiveScan", 4, a -> scanQueueItem(legacyAudit(true, a[0], a[1], a[2], (byte[]) a[3], null, null)))
         .on("doActiveScan", 5, a -> scanQueueItem(legacyAudit(true, a[0], a[1], a[2], (byte[]) a[3], null, a[4])))
         .on("doPassiveScan", a -> { legacyAudit(false, a[0], a[1], a[2], (byte[]) a[3], (byte[]) a[4], null); return null; })
         .on("registerMenuItem", a -> {
             Logs.error("[bridge] registerMenuItem (the pre-2015 menu API) is not bridged");
             throw Api.unsupported("IBurpExtenderCallbacks", "registerMenuItem");
         });
        callbacksObject = proxy("burp.IBurpExtenderCallbacks", o);
        return callbacksObject;
    }

    /** Burp settings the bridge can answer, by dotted path, in the units
     *  Burp stores them (milliseconds for timeouts). Real Burp's default for
     *  the normal timeout is 120 s. */
    private static final java.util.Map<String, Object> SETTINGS = java.util.Map.of(
            "project_options.connections.timeouts.normal_timeout", 120000);

    /** saveConfigAsJson(paths...): the requested settings as Burp prints
     *  them, one nesting level per line. A path the bridge has no value for
     *  is left out (and said once). */
    static String configJson(String[] paths) {
        java.util.Map<String, Object> tree = new java.util.LinkedHashMap<>();
        for (String path : paths) {
            Object v = SETTINGS.get(path);
            if (v == null) {
                Logs.error("[bridge] IBurpExtenderCallbacks.saveConfigAsJson: no value for '" + path + "' in WebProbe");
                continue;
            }
            java.util.Map<String, Object> at = tree;
            String[] k = path.split("\\.");
            for (int i = 0; i < k.length - 1; i++) {
                @SuppressWarnings("unchecked")
                java.util.Map<String, Object> next = (java.util.Map<String, Object>) at.computeIfAbsent(k[i], x -> new java.util.LinkedHashMap<String, Object>());
                at = next;
            }
            at.put(k[k.length - 1], v);
        }
        StringBuilder sb = new StringBuilder();
        writeTree(sb, tree, 0);
        return sb.toString();
    }

    /** One object, its keys one per line, nested objects opened on the
     *  key's own line. */
    @SuppressWarnings("unchecked")
    private static void writeTree(StringBuilder sb, java.util.Map<String, Object> m, int depth) {
        String pad = "    ".repeat(depth);
        sb.append("{\n");
        int i = 0;
        for (var e : m.entrySet()) {
            sb.append(pad).append("    \"").append(e.getKey()).append("\":");
            if (e.getValue() instanceof java.util.Map<?, ?> sub) {
                writeTree(sb, (java.util.Map<String, Object>) sub, depth + 1);
            } else {
                sb.append(e.getValue() instanceof String str ? "\"" + str + "\"" : String.valueOf(e.getValue()));
            }
            sb.append(++i < m.size() ? ",\n" : "\n");
        }
        sb.append(pad).append('}');
    }

    /** IMessageEditor over a plain text area (the bytes shown as Latin-1). */
    private static Object messageEditor(Object controller, boolean editable) {
        javax.swing.JTextArea area = new javax.swing.JTextArea(20, 80);
        area.setEditable(editable);
        area.setFont(new java.awt.Font(java.awt.Font.MONOSPACED, java.awt.Font.PLAIN, 12));
        javax.swing.JScrollPane pane = new javax.swing.JScrollPane(area);
        boolean[] modified = { false };
        area.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
            public void insertUpdate(javax.swing.event.DocumentEvent e) { modified[0] = true; }
            public void removeUpdate(javax.swing.event.DocumentEvent e) { modified[0] = true; }
            public void changedUpdate(javax.swing.event.DocumentEvent e) { modified[0] = true; }
        });
        return proxy("burp.IMessageEditor", Api.obj()
                .on("getComponent", a -> pane)
                .on("setMessage", a -> {
                    byte[] m = (byte[]) a[0];
                    area.setText(m == null ? "" : new String(m, L1));
                    area.setCaretPosition(0);
                    modified[0] = false;
                    return null;
                })
                .on("getMessage", a -> area.getText().getBytes(L1))
                .on("isMessageModified", a -> modified[0])
                .on("getSelectedData", a -> area.getSelectedText() == null ? null : area.getSelectedText().getBytes(L1))
                .on("getSelectionBounds", a -> new int[] { area.getSelectionStart(), area.getSelectionEnd() }));
    }

    private static Object textEditor(boolean editable) {
        javax.swing.JTextArea area = new javax.swing.JTextArea(20, 80);
        area.setEditable(editable);
        javax.swing.JScrollPane pane = new javax.swing.JScrollPane(area);
        return proxy("burp.ITextEditor", Api.obj()
                .on("getComponent", a -> pane)
                .on("setEditable", a -> { area.setEditable(Boolean.TRUE.equals(a[0])); return null; })
                .on("setText", a -> { area.setText(new String((byte[]) a[0], L1)); return null; })
                .on("getText", a -> area.getText().getBytes(L1))
                .on("isTextModified", a -> false)
                .on("getSelectedText", a -> area.getSelectedText() == null ? null : area.getSelectedText().getBytes(L1))
                .on("getSelectionBounds", a -> new int[] { area.getSelectionStart(), area.getSelectionEnd() })
                .on("setSearchExpression", a -> null));
    }

    /** Listener lists match by identity, like the registrations: two distinct
     *  objects that are equals() are two listeners. */
    private static void addUnique(List<Object> l, Object x) {
        for (Object o : l) if (o == x) return;
        l.add(x);
    }

    private static void removeIdentity(List<Object> l, Object x) {
        for (Object o : l) if (o == x) { l.remove(o); return; }
    }

    /** A legacy IProxyListener as Montoya proxy request and response
     *  handlers (#658): it runs for each message the proxy receives, may edit
     *  it through the IHttpRequestResponse it is given, and may set the
     *  intercept action. Drop is honoured. Intercept and do-not-intercept are
     *  mapped to the Montoya actions, but the sidecar reply to the engine
     *  carries only drop or continue (true for every Montoya extension, not
     *  just legacy ones), so they run as continue; the "and rehook" variants
     *  (0x10 to 0x12) act as their plain form. A changed service without
     *  changed bytes is applied to the message but is not carried back to the
     *  engine either. */
    private static void registerProxyListener(Object listener) {
        Method process;
        try {
            process = cls("burp.IProxyListener").getMethod("processProxyMessage", boolean.class, cls("burp.IInterceptedProxyMessage"));
        } catch (NoSuchMethodException e) {
            throw new IllegalStateException(e);
        }
        burp.api.montoya.proxy.http.ProxyRequestHandler requests = new burp.api.montoya.proxy.http.ProxyRequestHandler() {
            @Override
            public burp.api.montoya.proxy.http.ProxyRequestReceivedAction handleRequestReceived(burp.api.montoya.proxy.http.InterceptedRequest r) {
                Msg m = new Msg();
                m.request = r.toByteArray().getBytes();
                m.svc = Messages.svcOf(r.httpService());
                m.comment = r.annotations().notes();
                m.highlight = highlightName(r.annotations().highlightColor());
                // A copy: the listener may edit the array getRequest() returns in place.
                byte[] before = m.request.clone();
                Messages.Svc svcBefore = m.svc;
                int[] action = { 0 };
                call(process, listener, true, interceptedMessage(r.messageId(), r.listenerInterface(), r.sourceIpAddress(), message(m), action));
                Annotations ann = edited(r.annotations(), m);
                HttpRequest out = Arrays.equals(before, m.request) && java.util.Objects.equals(svcBefore, m.svc) ? r : (HttpRequest) Messages.request(m.request, m.svc, null, HttpRequest.class);
                return switch (action[0] & 0x0f) {
                    case 1 -> burp.api.montoya.proxy.http.ProxyRequestReceivedAction.intercept(out, ann);
                    case 2 -> burp.api.montoya.proxy.http.ProxyRequestReceivedAction.doNotIntercept(out, ann);
                    case 3 -> burp.api.montoya.proxy.http.ProxyRequestReceivedAction.drop();
                    default -> burp.api.montoya.proxy.http.ProxyRequestReceivedAction.continueWith(out, ann);
                };
            }

            @Override
            public burp.api.montoya.proxy.http.ProxyRequestToBeSentAction handleRequestToBeSent(burp.api.montoya.proxy.http.InterceptedRequest r) {
                return burp.api.montoya.proxy.http.ProxyRequestToBeSentAction.continueWith(r);
            }
        };
        burp.api.montoya.proxy.http.ProxyResponseHandler responses = new burp.api.montoya.proxy.http.ProxyResponseHandler() {
            @Override
            public burp.api.montoya.proxy.http.ProxyResponseReceivedAction handleResponseReceived(burp.api.montoya.proxy.http.InterceptedResponse r) {
                Msg m = new Msg();
                m.request = r.initiatingRequest().toByteArray().getBytes();
                m.response = r.toByteArray().getBytes();
                m.svc = Messages.svcOf(r.initiatingRequest().httpService());
                m.comment = r.annotations().notes();
                m.highlight = highlightName(r.annotations().highlightColor());
                byte[] before = m.response.clone();
                int[] action = { 0 };
                call(process, listener, false, interceptedMessage(r.messageId(), r.listenerInterface(), r.sourceIpAddress(), message(m), action));
                Annotations ann = edited(r.annotations(), m);
                HttpResponse out = m.response == null || Arrays.equals(before, m.response) ? r : (HttpResponse) Messages.response(m.response, null, HttpResponse.class);
                return switch (action[0] & 0x0f) {
                    case 1 -> burp.api.montoya.proxy.http.ProxyResponseReceivedAction.intercept(out, ann);
                    case 2 -> burp.api.montoya.proxy.http.ProxyResponseReceivedAction.doNotIntercept(out, ann);
                    case 3 -> burp.api.montoya.proxy.http.ProxyResponseReceivedAction.drop();
                    default -> burp.api.montoya.proxy.http.ProxyResponseReceivedAction.continueWith(out, ann);
                };
            }

            @Override
            public burp.api.montoya.proxy.http.ProxyResponseToBeSentAction handleResponseToBeSent(burp.api.montoya.proxy.http.InterceptedResponse r) {
                return burp.api.montoya.proxy.http.ProxyResponseToBeSentAction.continueWith(r);
            }
        };
        // One registration per listener object; registration and removal are
        // atomic with each other, and the request handler is withdrawn again if
        // the response handler cannot be registered.
        install("proxy", listener, () -> {
            burp.api.montoya.core.Registration a = Bridge.proxy().registerRequestHandler(requests);
            burp.api.montoya.core.Registration b;
            try {
                b = Bridge.proxy().registerResponseHandler(responses);
            } catch (RuntimeException | Error e) {
                a.deregister();
                throw e;
            }
            return Api.registration(() -> { a.deregister(); b.deregister(); });
        });
    }

    /** The IInterceptedProxyMessage handed to a legacy proxy listener. */
    private static Object interceptedMessage(int id, String listenerInterface, java.net.InetAddress client, Object info, int[] action) {
        return proxy("burp.IInterceptedProxyMessage", Api.obj()
                .on("getMessageReference", a -> id)
                .on("getMessageInfo", a -> info)
                .on("getInterceptAction", a -> action[0])
                .on("setInterceptAction", a -> { action[0] = ((Number) a[0]).intValue(); return null; })
                .on("getListenerInterface", a -> listenerInterface)
                // The proxied client's address (#885); loopback when it is
                // not known, as before.
                .on("getClientIpAddress", a -> client != null ? client : java.net.InetAddress.getLoopbackAddress()));
    }

    /** A legacy IIntruderPayloadProcessor as a Montoya PayloadProcessor, so
     *  it shows in the Intruder payload processing rules and runs in attacks
     *  (#656). The old method gets the current payload, the original payload
     *  and the insertion point's base value; a null answer leaves the
     *  payload as it was. */
    private static void registerPayloadProcessor(Object processor) {
        Method name;
        Method process;
        try {
            Class<?> iface = cls("burp.IIntruderPayloadProcessor");
            name = iface.getMethod("getProcessorName");
            process = iface.getMethod("processPayload", byte[].class, byte[].class, byte[].class);
        } catch (NoSuchMethodException e) {
            throw new IllegalStateException(e);
        }
        burp.api.montoya.intruder.PayloadProcessor p = Api.obj()
                .on("displayName", a -> String.valueOf(call(name, processor)))
                .on("processPayload", a -> {
                    burp.api.montoya.intruder.PayloadData d = (burp.api.montoya.intruder.PayloadData) a[0];
                    byte[] current = d.currentPayload().getBytes();
                    byte[] original = d.originalPayload().getBytes();
                    byte[] base = d.insertionPoint().baseValue().getBytes();
                    byte[] out = (byte[]) call(process, processor, current, original, base);
                    return Engine.processed(
                            burp.api.montoya.core.ByteArray.byteArray(out == null ? current : out),
                            burp.api.montoya.intruder.PayloadProcessingAction.USE_PAYLOAD);
                })
                .as(burp.api.montoya.intruder.PayloadProcessor.class);
        // One registration per processor object, and registration and removal
        // are atomic with each other: registering the same object again is a
        // no-op, and a removal cannot slip in between the engine registration
        // and the handle being stored.
        install("processor", processor, () -> Engine.intruder().registerPayloadProcessor(p));
    }

    /** A legacy ITab as a suite tab (#656): the caption and the component
     *  the old interface returns go to the same tab strip a Montoya
     *  registerSuiteTab uses. Registered once per ITab object. */
    private static void registerSuiteTab(Object tab) {
        Method caption;
        Method component;
        try {
            Class<?> iface = cls("burp.ITab");
            caption = iface.getMethod("getTabCaption");
            component = iface.getMethod("getUiComponent");
        } catch (NoSuchMethodException e) {
            throw new IllegalStateException(e);
        }
        // The registration lock is held only to claim the tab: the extension's
        // getters and the wait for the EDT run outside it (an EDT callback may
        // call removeSuiteTab, which needs the lock). A removal that arrives
        // while the tab is being added is applied as soon as it is in place.
        Object[] real = new Object[1];
        boolean[] removed = { false };
        Object pending = Api.registration(() -> {
            synchronized (real) {
                removed[0] = true;
                if (real[0] != null) ((burp.api.montoya.core.Registration) real[0]).deregister();
            }
        });
        if (!install("tab", tab, () -> pending)) return;
        try {
            String title = String.valueOf(call(caption, tab));
            java.awt.Component c = (java.awt.Component) call(component, tab);
            Ui.Tab shown = Ui.addSuiteTab(title, c);
            if (!Ui.startup) Ui.show();
            Ui.pushState();
            Object done = Api.registration(() -> Ui.removeTab(shown));
            synchronized (real) {
                real[0] = done;
                if (removed[0]) ((burp.api.montoya.core.Registration) done).deregister();
            }
        } catch (RuntimeException | Error e) {
            dereg("tab", tab);
            throw e;
        }
    }

    private static void dereg(String hook, Object legacy) {
        Object reg;
        synchronized (REGISTRATIONS) {
            reg = REGISTRATIONS.remove(new RegKey(hook, legacy));
        }
        if (reg instanceof burp.api.montoya.core.Registration r) r.deregister();
    }

    // ------------------------------------------------------------ scanner

    /** A legacy IScannerCheck as a Montoya ScanCheck inside WebProbe's scans.
     *  Passive and active (per insertion point) run; duplicate consolidation
     *  maps the old -1/0/1 answer onto Montoya's and applies it here against the
     *  issues this check already reported (WebProbe's engine does not call
     *  consolidateIssues itself; #849). A later duplicate answered "keep
     *  existing" is dropped; an issue already reported is never retracted.
     *  A failure inside one check call is caught and logged
     *  here (never silent), and that call returns no issues. */
    private static void registerScanner(Object legacy) {
        Class<?> iface = cls("burp.IScannerCheck");
        if (iface == null) throw new IllegalStateException("burp.IScannerCheck is not available to the extension");
        Method passive, active, consolidate;
        try {
            passive = iface.getMethod("doPassiveScan", cls("burp.IHttpRequestResponse"));
            active = iface.getMethod("doActiveScan", cls("burp.IHttpRequestResponse"), cls("burp.IScannerInsertionPoint"));
            consolidate = iface.getMethod("consolidateDuplicateIssues", cls("burp.IScanIssue"), cls("burp.IScanIssue"));
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("burp.IScannerCheck does not have the expected methods", e);
        }
        // Issues this check has reported, by URL path, so a later duplicate
        // can be consolidated against them as Burp does (bounded; #962).
        final Memory memory = new Memory();
        MEMORIES.add(memory);
        ScanCheck check = new ScanCheck() {
            /** Applies the legacy consolidateDuplicateIssues answer: KEEP_EXISTING
             *  drops the new issue; KEEP_NEW and KEEP_BOTH report it (an issue
             *  already handed to WebProbe cannot be taken back), and KEEP_NEW
             *  makes the new issue the one later duplicates are compared with.
             *  As in Burp, the old method is asked only about issues at the same
             *  URL (the IScannerCheck documentation: "multiple issues are
             *  reported for the same URL path by the same extension-provided
             *  check"); a same-named issue at another URL is a different finding
             *  (#961, #962). The method gets the extension's own IScanIssue
             *  objects, so its type and every other field are the ones it
             *  returned. What is accepted is remembered only once WebProbe has
             *  taken it (delivered()); a call whose issues never reach
             *  WebProbe leaves nothing behind that could drop a later copy. */
            private AuditResult consolidated(Object legacyIssues) {
                List<AuditIssue> out = new ArrayList<>();
                Memory.Batch batch = memory.batch();
                // One lock for comparing and reserving, so overlapping scans
                // see each other's accepted issues before either is
                // delivered (#1100 review).
                synchronized (memory) {
                    try {
                        if (legacyIssues instanceof Iterable<?> it) {
                            for (Object li : it) {
                                if (li == null) continue;
                                String path = urlPath(legacyUrl(li));
                                boolean drop = false;
                                List<Object> replaced = new ArrayList<>();
                                // Every existing issue is asked: a later
                                // KEEP_EXISTING still drops an issue an
                                // earlier one answered KEEP_NEW for.
                                for (Object existing : memory.compareSet(path)) {
                                    int v;
                                    try {
                                        Object r = invokeLegacy(consolidate, legacy, existing, li);
                                        v = r instanceof Number n ? n.intValue() : 0;
                                    } catch (Throwable t) {
                                        Logs.error("[bridge] legacy consolidateDuplicateIssues failed; both issues are kept: " + t);
                                        v = 0;
                                    }
                                    if (v < 0) {
                                        if (Engine.stillReported(memory.scanOf(existing), auditIssue(existing))) { drop = true; break; }
                                        replaced.add(existing);
                                    }
                                    if (v > 0) replaced.add(existing);
                                }
                                if (drop) continue;
                                out.add(auditIssue(li));
                                batch.reserve(path, li, replaced);
                            }
                        }
                    } catch (RuntimeException | Error e) {
                        batch.cancel();
                        throw e;
                    }
                }
                UNDELIVERED.set(batch);
                return AuditResult.auditResult(out);
            }

            @Override
            public AuditResult activeAudit(HttpRequestResponse base, AuditInsertionPoint point) {
                // One point's failure must not skip the remaining points.
                try {
                    return consolidated(invokeLegacy(active, legacy, legacyMessage(base), insertionPoint(point)));
                } catch (Throwable t) {
                    Logs.error("[bridge] legacy scan check failed on insertion point " + point.name() + ": " + t);
                    return issuesOf(null);
                }
            }

            @Override
            public AuditResult passiveAudit(HttpRequestResponse base) {
                try {
                    return consolidated(invokeLegacy(passive, legacy, legacyMessage(base)));
                } catch (Throwable t) {
                    Logs.error("[bridge] legacy passive scan check failed: " + t);
                    return issuesOf(null);
                }
            }

            @Override
            public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue added) {
                Object r = invokeLegacy(consolidate, legacy, legacyIssue(existing), legacyIssue(added));
                int v = r instanceof Number n ? n.intValue() : 0;
                return v < 0 ? ConsolidationAction.KEEP_EXISTING : v > 0 ? ConsolidationAction.KEEP_NEW : ConsolidationAction.KEEP_BOTH;
            }
        };
        if (!install("scanner", legacy, () -> Engine.reg(Engine.LEGACY, check))) {
            Logs.error("[bridge] registerScannerCheck: this check is already registered; ignoring the second registration");
        }
    }

    /** Every registered check's memory. */
    private static final List<Memory> MEMORIES = new java.util.concurrent.CopyOnWriteArrayList<>();

    /** Another project was loaded (Engine.forgetScans). */
    static void forgetScans() {
        for (Memory m : MEMORIES) m.clear();
    }

    /** A legacy check's reported issues by URL path, for duplicate
     *  consolidation (#962). Accepted issues are reserved while their call
     *  is compared (other calls compare against them too) and become
     *  remembered once WebProbe has them (Batch.commit) or are released if
     *  it never does (Batch.cancel). Issues are matched by identity, never
     *  equals. Bounded at MEMORY_CAP remembered issues: past it the paths
     *  that took an issue least recently are forgotten first, so the issues
     *  still compared are the ones the scan is working near. Callers hold
     *  the Memory's lock for compareSet and Batch.reserve. */
    static final class Memory {
        static final int MEMORY_CAP = 10000;
        /** Insertion order is recency: a path moves to the end only when
         *  an issue is committed for it. */
        private final java.util.LinkedHashMap<String, List<Object>> byPath = new java.util.LinkedHashMap<>();
        private final java.util.Map<String, List<Object>> reserved = new java.util.HashMap<>();
        private final java.util.Map<Object, Boolean> superseded = new java.util.IdentityHashMap<>();
        /** The scan each reserved or remembered issue came from (Engine.SCAN). */
        private final java.util.Map<Object, String> scans = new java.util.IdentityHashMap<>();
        private int count;
        private boolean capLogged;

        Batch batch() { return new Batch(); }

        /** The scan that reported an issue of the compare set. */
        String scanOf(Object issue) { return scans.getOrDefault(issue, ""); }

        /** Forget the remembered issues; reserved ones belong to a call that
         *  is still running. */
        synchronized void clear() {
            for (List<Object> l : byPath.values()) for (Object o : l) { superseded.remove(o); scans.remove(o); }
            byPath.clear();
            count = 0;
        }

        /** Remembered and reserved issues at path that nothing replaced. */
        List<Object> compareSet(String path) {
            List<Object> out = new ArrayList<>();
            for (Object o : byPath.getOrDefault(path, List.of())) if (!superseded.containsKey(o)) out.add(o);
            for (Object o : reserved.getOrDefault(path, List.of())) if (!superseded.containsKey(o)) out.add(o);
            return out;
        }

        private static boolean removeSame(List<Object> l, Object o) {
            if (l == null) return false;
            for (int i = 0; i < l.size(); i++) if (l.get(i) == o) { l.remove(i); return true; }
            return false;
        }

        /** The issues one call accepted. */
        final class Batch {
            private final List<Object[]> items = new ArrayList<>(); // {path, issue, replaced list}
            private boolean done;

            /** Caller holds the Memory's lock. */
            void reserve(String path, Object issue, List<Object> replaced) {
                reserved.computeIfAbsent(path, k -> new ArrayList<>()).add(issue);
                scans.put(issue, Engine.SCAN.get());
                for (Object r : replaced) superseded.put(r, Boolean.TRUE);
                items.add(new Object[] { path, issue, replaced });
            }

            /** WebProbe has the issues: remember them. */
            void commit() {
                synchronized (Memory.this) {
                    if (done) return;
                    done = true;
                    for (Object[] it : items) {
                        String path = (String) it[0];
                        removeSame(reserved.get(path), it[1]);
                        if (reserved.containsKey(path) && reserved.get(path).isEmpty()) reserved.remove(path);
                        @SuppressWarnings("unchecked")
                        List<Object> replaced = (List<Object>) it[2];
                        List<Object> l = byPath.remove(path);
                        if (l == null) l = new ArrayList<>();
                        for (Object r : replaced) if (removeSame(l, r)) { count--; scans.remove(r); }
                        l.add(it[1]);
                        count++;
                        byPath.put(path, l); // now the most recent path
                    }
                    var e = byPath.entrySet().iterator();
                    while (count > MEMORY_CAP && e.hasNext()) {
                        var oldest = e.next();
                        count -= oldest.getValue().size();
                        for (Object o : oldest.getValue()) { superseded.remove(o); scans.remove(o); }
                        e.remove();
                        if (!capLogged) {
                            capLogged = true;
                            Logs.error("[bridge] legacy scan check: more than " + MEMORY_CAP + " issues reported; the least recently used URLs are no longer compared for duplicates");
                        }
                    }
                    // A replaced issue that is gone needs no mark.
                    superseded.keySet().removeIf(o -> !contains(o));
                }
            }

            /** WebProbe never got the issues: release them and their marks. */
            void cancel() {
                synchronized (Memory.this) {
                    if (done) return;
                    done = true;
                    for (Object[] it : items) {
                        String path = (String) it[0];
                        removeSame(reserved.get(path), it[1]);
                        if (reserved.containsKey(path) && reserved.get(path).isEmpty()) reserved.remove(path);
                        @SuppressWarnings("unchecked")
                        List<Object> replaced = (List<Object>) it[2];
                        for (Object r : replaced) superseded.remove(r);
                        scans.remove(it[1]);
                    }
                }
            }
        }

        private boolean contains(Object o) {
            for (List<Object> l : byPath.values()) for (Object x : l) if (x == o) return true;
            for (List<Object> l : reserved.values()) for (Object x : l) if (x == o) return true;
            return false;
        }
    }

    /** The accepted issues of the last legacy check call on this thread, not
     *  yet handed to WebProbe (#962). */
    private static final ThreadLocal<Memory.Batch> UNDELIVERED = new ThreadLocal<>();

    /** Batches in the reply to a scan message, by its id, until WebProbe
     *  says whether it received that reply (#962 review). Each id is
     *  touched only on its scan's lane. */
    private static final java.util.Map<Integer, List<Memory.Batch>> AWAITING = new java.util.concurrent.ConcurrentHashMap<>();

    /** The issues of the last legacy check call on this thread are in the
     *  reply to scan message id: hold them until WebProbe confirms it. */
    static void delivered(int id) {
        Memory.Batch b = UNDELIVERED.get();
        UNDELIVERED.remove();
        if (b != null) AWAITING.computeIfAbsent(id, k -> new ArrayList<>()).add(b);
    }

    /** WebProbe's word on the reply to scan message id: it has the issues
     *  (remember them), or it gave up before the reply came (release
     *  them, so the same issue is reported by a later scan). */
    static void received(int id, boolean ok) {
        List<Memory.Batch> held = AWAITING.remove(id);
        if (held == null) return;
        for (Memory.Batch b : held) {
            if (ok) b.commit();
            else b.cancel();
        }
    }

    /** The last call's issues did not reach WebProbe: release them. */
    static void undelivered() {
        Memory.Batch b = UNDELIVERED.get();
        UNDELIVERED.remove();
        if (b != null) b.cancel();
    }

    /** An issue's URL as text (empty when it has none). */
    private static String legacyUrl(Object issue) {
        Object url = getter(cls("burp.IScanIssue"), issue, "getUrl");
        return url == null ? "" : url.toString();
    }

    /** An issue's URL without query and fragment: the "same URL path" Burp
     *  consolidates on. The scheme and host are case-insensitive, the path is
     *  not. A null URL compares as empty. */
    private static String urlPath(String url) {
        if (url == null) return "";
        int cut = url.length();
        for (char c : new char[] { '?', '#' }) {
            int at = url.indexOf(c);
            if (at >= 0 && at < cut) cut = at;
        }
        String u = url.substring(0, cut);
        int scheme = u.indexOf("://");
        if (scheme >= 0) {
            int slash = u.indexOf('/', scheme + 3);
            if (slash < 0) slash = u.length();
            u = u.substring(0, slash).toLowerCase(java.util.Locale.ROOT) + u.substring(slash);
        }
        return u;
    }

    private static Object invokeLegacy(Method m, Object target, Object... args) {
        try {
            return m.invoke(target, args);
        } catch (InvocationTargetException e) {
            throw sneaky(e.getCause());
        } catch (IllegalAccessException e) {
            throw new IllegalStateException(e);
        }
    }

    @SuppressWarnings("unchecked")
    private static <T extends Throwable> RuntimeException sneaky(Throwable t) throws T {
        throw (T) t;
    }

    private static Object legacyMessage(HttpRequestResponse rr) {
        byte[] req = Messages.rawOf(rr.request());
        byte[] resp = rr.hasResponse() ? Messages.rawOf(rr.response()) : null;
        return message(req, resp, Messages.svcOf(rr.request().httpService()), "", "");
    }

    private static HttpRequestResponse montoyaMessage(Object legacyMessage) {
        Msg m = unpack(legacyMessage);
        HttpRequest req = (HttpRequest) Messages.request(m.request, m.svc, null, HttpRequest.class);
        HttpResponse resp = m.response == null || m.response.length == 0 ? null : (HttpResponse) Messages.response(m.response, null, HttpResponse.class);
        return Messages.requestResponse(req, resp, Messages.annotations("", HighlightColor.NONE));
    }

    /** The span of the payload in a request built with it, found by diffing
     *  against the same request built with an empty payload. A payload in the
     *  body also changes Content-Length, which sits before the body: when the
     *  two requests have the same headers apart from Content-Length and the
     *  bodies differ, only the bodies are compared, so the span does not
     *  stretch back into the header (#968). Anything else (a payload in the
     *  URL or a header, a Content-Length point with the same body) is
     *  compared over the whole request. */
    static int[] payloadSpan(byte[] built, byte[] empty) {
        int bb = bodyStart(built), eb = bodyStart(empty);
        int from = 0, emptyFrom = 0;
        if (bb >= 0 && eb >= 0
                && !java.util.Arrays.equals(built, bb, built.length, empty, eb, empty.length)
                && stripLength(new String(built, 0, bb, java.nio.charset.StandardCharsets.ISO_8859_1))
                        .equals(stripLength(new String(empty, 0, eb, java.nio.charset.StandardCharsets.ISO_8859_1)))) {
            from = bb;
            emptyFrom = eb;
        }
        int max = Math.min(built.length - from, empty.length - emptyFrom), pre = 0;
        while (pre < max && built[from + pre] == empty[emptyFrom + pre]) pre++;
        int suf = 0;
        while (suf < max - pre && built[built.length - 1 - suf] == empty[empty.length - 1 - suf]) suf++;
        return new int[] { from + pre, built.length - suf };
    }

    /** The offset just after the blank line that ends the headers, or -1. */
    private static int bodyStart(byte[] raw) {
        for (int i = 0; i + 3 < raw.length; i++) {
            if (raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') return i + 4;
        }
        return -1;
    }

    private static String stripLength(String headers) {
        // The whole field line, line ending included, so a Content-Length that
        // is on one side only (a bodyless request has none) does not make the
        // headers differ.
        return headers.replaceAll("(?im)^content-length:[^\r\n]*(\r\n)?", "");
    }

    private static final java.util.Set<String> WARNED_POINT_TYPES = java.util.concurrent.ConcurrentHashMap.newKeySet();

    /** IScannerInsertionPoint over a Montoya insertion point. */
    private static Object insertionPoint(AuditInsertionPoint p) {
        return proxy("burp.IScannerInsertionPoint", Api.obj()
                .on("getInsertionPointName", a -> p.name())
                .on("getBaseValue", a -> p.baseValue())
                .on("buildRequest", a -> Messages.rawOf(p.buildHttpRequestWithPayload(burp.api.montoya.core.ByteArray.byteArray((byte[]) a[0]))))
                .on("getPayloadOffsets", a -> {
                    byte[] payload = (byte[]) a[0];
                    var bytes = burp.api.montoya.core.ByteArray.byteArray(payload);
                    List<burp.api.montoya.core.Range> r = p.issueHighlights(bytes);
                    if (r != null && !r.isEmpty()) return new int[] { r.get(0).startIndexInclusive(), r.get(0).endIndexExclusive() };
                    // WebProbe's own points report no highlight: diff the
                    // request built with this payload against one built with an
                    // empty payload. The changed span is the payload, also when
                    // the point encodes it, and earlier identical text in the
                    // request cannot be mistaken for it.
                    byte[] built = Messages.rawOf(p.buildHttpRequestWithPayload(bytes));
                    byte[] empty = Messages.rawOf(p.buildHttpRequestWithPayload(burp.api.montoya.core.ByteArray.byteArray(new byte[0])));
                    return payloadSpan(built, empty);
                })
                .on("getInsertionPointType", a -> {
                    String t = p.type().name();
                    try {
                        return (byte) constant("burp.IScannerInsertionPoint", "INS_" + t);
                    } catch (IllegalStateException e) {
                        if (WARNED_POINT_TYPES.add(t)) {
                            Logs.error("[bridge] insertion point type " + t + " has no legacy INS_ constant; reporting INS_EXTENSION_PROVIDED");
                        }
                        return (byte) constant("burp.IScannerInsertionPoint", "INS_EXTENSION_PROVIDED");
                    }
                })
                .text("IScannerInsertionPoint " + p.name()));
    }

    /** callbacks.doActiveScan and doPassiveScan (#838): the request goes to
     *  a WebProbe audit, as Montoya's scanner().startAudit does with the
     *  LEGACY_ACTIVE_AUDIT_CHECKS or LEGACY_PASSIVE_AUDIT_CHECKS
     *  configuration. An active scan is a task in WebProbe's queue and scans
     *  under WebProbe's settings; insertion point offsets ({start, end}
     *  pairs) restrict the points attacked. A passive scan sends nothing. */
    private static burp.api.montoya.scanner.audit.Audit legacyAudit(boolean active, Object host, Object port, Object https,
            byte[] request, byte[] response, Object offsets) {
        if (request == null) throw new IllegalArgumentException("doActiveScan/doPassiveScan: request is null");
        Messages.Svc svc = new Messages.Svc(String.valueOf(host), ((Number) port).intValue(), Boolean.TRUE.equals(https));
        HttpRequest req = (HttpRequest) Messages.request(request, svc, null, HttpRequest.class);
        var audit = (burp.api.montoya.scanner.audit.Audit) Engine.startAudit(active ? "LEGACY_ACTIVE_AUDIT_CHECKS" : "LEGACY_PASSIVE_AUDIT_CHECKS");
        if (response != null && response.length > 0) {
            HttpResponse resp = (HttpResponse) Messages.response(response, null, HttpResponse.class);
            audit.addRequestResponse(Messages.requestResponse(req, resp, Messages.annotations("", HighlightColor.NONE)));
        } else if (offsets instanceof List<?> l && !l.isEmpty()) {
            List<burp.api.montoya.core.Range> ranges = new ArrayList<>();
            for (Object o : l) {
                int[] r = (int[]) o;
                ranges.add(burp.api.montoya.core.Range.range(r[0], r[1]));
            }
            audit.addRequest(req, ranges);
        } else {
            audit.addRequest(req);
        }
        return audit;
    }

    /** IScanQueueItem over the audit doActiveScan started (#838). The
     *  percentage is 0 until the audit has finished, then 100: WebProbe
     *  reports no finer progress. cancel() deletes the audit's tasks. */
    private static Object scanQueueItem(burp.api.montoya.scanner.audit.Audit audit) {
        return proxy("burp.IScanQueueItem", Api.obj()
                .on("getStatus", a -> audit.statusMessage())
                .on("getPercentageComplete", a -> {
                    // statusMessage() joins the items' states, as Burp's
                    // does: "finished" alone once every item has finished.
                    return (byte) ("finished".equals(audit.statusMessage()) ? 100 : 0);
                })
                .on("getNumRequests", a -> audit.requestCount())
                .on("getNumErrors", a -> audit.errorCount())
                .on("getNumInsertionPoints", a -> audit.insertionPointCount())
                .on("cancel", a -> { audit.delete(); return null; })
                .on("getIssues", a -> {
                    // Audit.issues() throws when there are none, as Burp's
                    // does; the legacy queue item has an empty array then.
                    List<AuditIssue> found;
                    try { found = audit.issues(); }
                    catch (UnsupportedOperationException none) { found = List.of(); }
                    Object[] out = (Object[]) java.lang.reflect.Array.newInstance(cls("burp.IScanIssue"), found.size());
                    for (int k = 0; k < out.length; k++) out[k] = legacyIssue(found.get(k));
                    return out;
                })
                .text("IScanQueueItem"));
    }

    /** helpers.makeScannerInsertionPoint (#837): an insertion point over
     *  bytes from..to of baseRequest. buildRequest puts the payload there
     *  and, when the point is in the body, sets Content-Length to the new
     *  body length; getPayloadOffsets is the payload's span in that built
     *  request. */
    static Object scannerInsertionPoint(String name, byte[] base, int from, int to) {
        if (base == null || from < 0 || to < from || to > base.length)
            throw new IllegalArgumentException("makeScannerInsertionPoint: offsets " + from + ".." + to + " are outside the request");
        int body = bodyStart(base);
        if (body >= 0 && from >= body && hasHeader(base, body, "transfer-encoding"))
            throw new IllegalArgumentException("makeScannerInsertionPoint: a body insertion point in a request with Transfer-Encoding is not supported");
        String baseValue = new String(base, from, to - from, java.nio.charset.StandardCharsets.ISO_8859_1);
        java.util.function.Function<byte[], byte[]> build = payload -> spliceRequest(base, from, to, payload == null ? new byte[0] : payload);
        return proxy("burp.IScannerInsertionPoint", Api.obj()
                .on("getInsertionPointName", a -> name)
                .on("getBaseValue", a -> baseValue)
                .on("buildRequest", a -> build.apply((byte[]) a[0]))
                .on("getPayloadOffsets", a -> {
                    byte[] p = a[0] == null ? new byte[0] : (byte[]) a[0];
                    int shift = build.apply(p).length - (base.length - (to - from) + p.length);
                    return new int[] { from + shift, from + shift + p.length };
                })
                .on("getInsertionPointType", a -> (byte) constant("burp.IScannerInsertionPoint", "INS_EXTENSION_PROVIDED"))
                .text("IScannerInsertionPoint " + name));
    }

    /** Whether the head (bytes before body) has a header called name. */
    private static boolean hasHeader(byte[] req, int body, String name) {
        for (String l : new String(req, 0, body, java.nio.charset.StandardCharsets.ISO_8859_1).split("\r?\n")) {
            int c = l.indexOf(':');
            if (c > 0 && l.substring(0, c).trim().equalsIgnoreCase(name)) return true;
        }
        return false;
    }

    /** base with bytes from..to replaced by payload. A body point also
     *  replaces every Content-Length header with one carrying the new body
     *  length, adding it when there was none (#1102 review: a missing or
     *  repeated header leaves the body misframed). The header comes before
     *  the body, so the payload moves by the header's change. */
    static byte[] spliceRequest(byte[] base, int from, int to, byte[] payload) {
        byte[] out = new byte[base.length - (to - from) + payload.length];
        System.arraycopy(base, 0, out, 0, from);
        System.arraycopy(payload, 0, out, from, payload.length);
        System.arraycopy(base, to, out, from + payload.length, base.length - to);
        int body = bodyStart(out);
        if (body < 0 || from < body) return out;
        String head = new String(out, 0, body, java.nio.charset.StandardCharsets.ISO_8859_1);
        String eol = head.endsWith("\r\n\r\n") ? "\r\n" : "\n";
        StringBuilder fixed = new StringBuilder();
        for (String l : head.substring(0, head.length() - 2 * eol.length()).split("\r?\n", -1)) {
            int c = l.indexOf(':');
            if (c > 0 && l.substring(0, c).trim().equalsIgnoreCase("content-length")) continue;
            fixed.append(l).append(eol);
        }
        fixed.append("Content-Length: ").append(out.length - body).append(eol).append(eol);
        byte[] h = fixed.toString().getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
        byte[] res = new byte[h.length + out.length - body];
        System.arraycopy(h, 0, res, 0, h.length);
        System.arraycopy(out, body, res, h.length, out.length - body);
        return res;
    }

    /** The issues a legacy check returned, as a Montoya AuditResult. */
    private static AuditResult issuesOf(Object legacyIssues) {
        List<AuditIssue> out = new ArrayList<>();
        if (legacyIssues instanceof Iterable<?> it) {
            for (Object i : it) if (i != null) out.add(auditIssue(i));
        }
        return AuditResult.auditResult(out);
    }

    private static Object getter(Class<?> c, Object o, String name) {
        try {
            return c.getMethod(name).invoke(o);
        } catch (InvocationTargetException e) {
            throw sneaky(e.getCause());
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("IScanIssue." + name + " failed", e);
        }
    }

    private static AuditIssue auditIssue(Object issue) {
        Class<?> c = cls("burp.IScanIssue");
        String sev = String.valueOf(getter(c, issue, "getSeverity"));
        String conf = String.valueOf(getter(c, issue, "getConfidence"));
        AuditIssueSeverity severity = Engine.severity(sev);
        Object[] msgs = (Object[]) getter(c, issue, "getHttpMessages");
        List<HttpRequestResponse> rrs = new ArrayList<>();
        if (msgs != null) for (Object m : msgs) rrs.add(montoyaMessage(m));
        Object url = getter(c, issue, "getUrl");
        return AuditIssue.auditIssue(
                String.valueOf(getter(c, issue, "getIssueName")),
                nz(getter(c, issue, "getIssueDetail")),
                nz(getter(c, issue, "getRemediationDetail")),
                url == null ? "" : url.toString(),
                severity,
                Engine.confidence(conf),
                nz(getter(c, issue, "getIssueBackground")),
                nz(getter(c, issue, "getRemediationBackground")),
                severity,
                rrs);
    }

    private static String nz(Object o) {
        return o == null ? "" : o.toString();
    }

    /** IScanIssue over a Montoya issue (for consolidation). */
    private static Object legacyIssue(AuditIssue i) {
        return proxy("burp.IScanIssue", Api.obj()
                .on("getUrl", a -> new URL(i.baseUrl()))
                .on("getIssueName", a -> i.name())
                .on("getIssueType", a -> 0x08000000)
                .on("getSeverity", a -> switch (i.severity()) { case HIGH -> "High"; case MEDIUM -> "Medium"; case LOW -> "Low"; case FALSE_POSITIVE -> "False positive"; default -> "Information"; })
                .on("getConfidence", a -> switch (i.confidence()) { case CERTAIN -> "Certain"; case FIRM -> "Firm"; default -> "Tentative"; })
                .on("getIssueBackground", a -> i.definition().background())
                .on("getRemediationBackground", a -> i.definition().remediation())
                .on("getIssueDetail", a -> i.detail())
                .on("getRemediationDetail", a -> i.remediation())
                .on("getHttpMessages", a -> {
                    // An issue made with a null list has no messages.
                    List<HttpRequestResponse> rrs = i.requestResponses() == null ? List.of() : i.requestResponses();
                    Object[] out = (Object[]) java.lang.reflect.Array.newInstance(cls("burp.IHttpRequestResponse"), rrs.size());
                    for (int k = 0; k < out.length; k++) out[k] = legacyMessage(rrs.get(k));
                    return out;
                })
                .on("getHttpService", a -> service(Messages.svcOf(i.httpService())))
                .on("getHost", a -> Messages.svcOf(i.httpService()).host())
                .on("getPort", a -> Messages.svcOf(i.httpService()).port())
                .on("getProtocol", a -> Messages.svcOf(i.httpService()).secure() ? "https" : "http")
                .text("IScanIssue " + i.name()));
    }

    // ------------------------------------------------------------ tool flags

    private static final String[] TOOLS = { "SUITE", "TARGET", "PROXY", "SPIDER", "SCANNER", "INTRUDER", "REPEATER", "SEQUENCER", "DECODER", "COMPARER", "EXTENDER" };

    /** Montoya ToolType name to the legacy TOOL_* flag (0 when none). */
    static int toolFlag(String montoyaName) {
        String n = switch (montoyaName) {
            case "SUITE" -> "SUITE";
            case "TARGET" -> "TARGET";
            case "PROXY" -> "PROXY";
            case "SCANNER" -> "SCANNER";
            case "INTRUDER" -> "INTRUDER";
            case "REPEATER" -> "REPEATER";
            case "SEQUENCER" -> "SEQUENCER";
            case "DECODER" -> "DECODER";
            case "COMPARER" -> "COMPARER";
            case "EXTENSIONS" -> "EXTENDER";
            default -> null;
        };
        return n == null ? 0 : constant("burp.IBurpExtenderCallbacks", "TOOL_" + n);
    }

    private static String toolName(int flag) {
        for (String t : TOOLS) {
            if (constant("burp.IBurpExtenderCallbacks", "TOOL_" + t) == flag) return t.charAt(0) + t.substring(1).toLowerCase(Locale.ROOT);
        }
        return "";
    }

    // ------------------------------------------------------------ messages

    /** A mutable IHttpRequestResponse. */
    static final class Msg {
        byte[] request;
        byte[] response;
        Messages.Svc svc;
        String comment = "";
        String highlight = "";
        Object proxy;
    }

    static Object message(byte[] request, byte[] response, Messages.Svc svc, String comment, String highlight) {
        Msg m = new Msg();
        m.request = request == null ? new byte[0] : request;
        m.response = response;
        m.svc = svc;
        m.comment = comment == null ? "" : comment;
        m.highlight = highlight == null ? "" : highlight;
        return message(m);
    }

    static Object message(Msg m) {
        m.proxy = proxy("burp.IHttpRequestResponse", messageTable(m));
        return m.proxy;
    }

    private static Api.Obj messageTable(Msg m) {
        Api.Obj o = Api.obj();
        o.on("getRequest", a -> m.request)
         .on("setRequest", a -> { m.request = a[0] == null ? new byte[0] : (byte[]) a[0]; return null; })
         .on("getResponse", a -> m.response)
         .on("setResponse", a -> { m.response = (byte[]) a[0]; return null; })
         .on("getComment", a -> m.comment)
         .on("setComment", a -> { m.comment = a[0] == null ? "" : String.valueOf(a[0]); return null; })
         .on("getHighlight", a -> m.highlight)
         .on("setHighlight", a -> { m.highlight = a[0] == null ? "" : String.valueOf(a[0]); return null; })
         .on("getHttpService", a -> service(m.svc))
         .on("setHttpService", a -> { m.svc = svcOf(a[0]); return null; })
         .on("getHost", a -> m.svc.host())
         .on("getPort", a -> m.svc.port())
         .on("getProtocol", a -> m.svc.secure() ? "https" : "http")
         .on("setHost", a -> { m.svc = new Messages.Svc(String.valueOf(a[0]), m.svc.port(), m.svc.secure()); return null; })
         .on("setPort", a -> { m.svc = new Messages.Svc(m.svc.host(), ((Number) a[0]).intValue(), m.svc.secure()); return null; })
         .on("setProtocol", a -> { m.svc = new Messages.Svc(m.svc.host(), m.svc.port(), "https".equalsIgnoreCase(String.valueOf(a[0]))); return null; })
         .on("getUrl", a -> new URL(((HttpRequest) Messages.request(m.request, m.svc, null, HttpRequest.class)).url()))
         .on("getStatusCode", a -> m.response == null ? (short) 0 : ((HttpResponse) Messages.response(m.response, null, HttpResponse.class)).statusCode())
         .text("IHttpRequestResponse");
        return o;
    }

    static Object service(Messages.Svc s) {
        return proxy("burp.IHttpService", Api.obj()
                .on("getHost", a -> s.host())
                .on("getPort", a -> s.port())
                .on("getProtocol", a -> s.secure() ? "https" : "http")
                .text(s.origin()));
    }

    static Messages.Svc svcOf(Object legacyService) {
        if (legacyService == null) return new Messages.Svc("", 80, false);
        try {
            Class<?> c = cls("burp.IHttpService");
            String host = (String) c.getMethod("getHost").invoke(legacyService);
            int port = (Integer) c.getMethod("getPort").invoke(legacyService);
            String proto = (String) c.getMethod("getProtocol").invoke(legacyService);
            return new Messages.Svc(host, port, "https".equalsIgnoreCase(proto));
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The request/response bytes and service of a legacy IHttpRequestResponse. */
    private static Msg unpack(Object legacyMessage) {
        try {
            Class<?> c = cls("burp.IHttpRequestResponse");
            Msg m = new Msg();
            m.request = (byte[]) c.getMethod("getRequest").invoke(legacyMessage);
            m.response = (byte[]) c.getMethod("getResponse").invoke(legacyMessage);
            m.svc = svcOf(c.getMethod("getHttpService").invoke(legacyMessage));
            return m;
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------ http

    private static Object send(Object legacyService, byte[] request) {
        Messages.Svc svc = svcOf(legacyService);
        return exchange(svc, request);
    }

    private static Object send(Object host, Object port, Object https, byte[] request) {
        return exchange(new Messages.Svc(String.valueOf(host), ((Number) port).intValue(), Boolean.TRUE.equals(https)), request);
    }

    private static Object exchange(Messages.Svc svc, byte[] request) {
        String[] err = new String[1];
        byte[] resp = Wire.sendRequest(request, svc.host(), svc.port(), svc.secure(), err);
        if (resp == null) Logs.error("makeHttpRequest to " + svc + " failed: " + err[0]);
        return message(request, resp, svc, "", "");
    }

    private static byte[] responseBytes(Object message) {
        byte[] r = unpack(message).response;
        return r == null ? new byte[0] : r;
    }

    // ------------------------------------------------------------ listeners

    private static void registerState(Object listener) {
        ExtensionUnloadingHandler h = () -> {
            try {
                cls("burp.IExtensionStateListener").getMethod("extensionUnloaded").invoke(listener);
            } catch (InvocationTargetException e) {
                throw new RuntimeException(e.getCause());
            } catch (ReflectiveOperationException e) {
                throw new RuntimeException(e);
            }
        };
        install("state", listener, () -> Bridge.register(Bridge.UNLOADING, h));
    }

    private static void registerHttp(Object listener) {
        Method process;
        try {
            process = cls("burp.IHttpListener").getMethod("processHttpMessage", int.class, boolean.class, cls("burp.IHttpRequestResponse"));
        } catch (NoSuchMethodException e) {
            throw new IllegalStateException(e);
        }
        HttpHandler h = new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
                Msg m = new Msg();
                m.request = r.toByteArray().getBytes();
                m.svc = Messages.svcOf(r.httpService());
                m.comment = r.annotations().notes();
                m.highlight = highlightName(r.annotations().highlightColor());
                byte[] before = m.request;
                call(process, listener, toolFlag(r.toolSource().toolType().name()), true, message(m));
                Annotations ann = edited(r.annotations(), m);
                if (Arrays.equals(before, m.request)) return ann == r.annotations() ? RequestToBeSentAction.continueWith(r) : RequestToBeSentAction.continueWith(r, ann);
                HttpRequest req = (HttpRequest) Messages.request(m.request, m.svc, null, HttpRequest.class);
                return RequestToBeSentAction.continueWith(req, ann);
            }

            @Override
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived r) {
                Msg m = new Msg();
                m.request = r.initiatingRequest().toByteArray().getBytes();
                m.response = r.toByteArray().getBytes();
                m.svc = Messages.svcOf(r.initiatingRequest().httpService());
                m.comment = r.annotations().notes();
                m.highlight = highlightName(r.annotations().highlightColor());
                byte[] before = m.response;
                call(process, listener, toolFlag(r.toolSource().toolType().name()), false, message(m));
                Annotations ann = edited(r.annotations(), m);
                if (m.response == null || Arrays.equals(before, m.response)) return ann == r.annotations() ? ResponseReceivedAction.continueWith(r) : ResponseReceivedAction.continueWith(r, ann);
                HttpResponse resp = (HttpResponse) Messages.response(m.response, null, HttpResponse.class);
                return ResponseReceivedAction.continueWith(resp, ann);
            }
        };
        install("http", listener, () -> Bridge.register(Bridge.HTTP_HANDLERS, h));
    }

    private static String highlightName(HighlightColor c) {
        return c == null || c == HighlightColor.NONE ? "" : c.name().toLowerCase(Locale.ROOT);
    }

    /** The exchange's annotations after the listener ran (the same object
     *  when nothing changed). */
    private static Annotations edited(Annotations now, Msg m) {
        String color = highlightName(now.highlightColor());
        if (m.comment.equals(now.notes()) && m.highlight.equals(color)) return now;
        return Messages.annotations(m.comment, Bridge_color(m.highlight));
    }

    private static HighlightColor Bridge_color(String name) { return MontoyaBridge.color(name); }

    private static Object call(Method m, Object target, Object... args) {
        try {
            return m.invoke(target, args);
        } catch (InvocationTargetException e) {
            if (e.getCause() instanceof RuntimeException re) throw re;
            throw new RuntimeException(e.getCause());
        } catch (IllegalAccessException e) {
            throw new RuntimeException(e);
        }
    }

    // ------------------------------------------------------------ context menu

    private static void registerMenu(Object factory) {
        Method create;
        try {
            create = cls("burp.IContextMenuFactory").getMethod("createMenuItems", cls("burp.IContextMenuInvocation"));
        } catch (NoSuchMethodException e) {
            throw new IllegalStateException(e);
        }
        ContextMenuItemsProvider p = new ContextMenuItemsProvider() {
            @Override
            @SuppressWarnings("unchecked")
            public List<Component> provideMenuItems(ContextMenuEvent event) {
                Object items = call(create, factory, invocation(event));
                List<Component> out = new ArrayList<>();
                if (items instanceof List<?> l) for (Object o : l) if (o instanceof Component c) out.add(c);
                return out;
            }
        };
        install("menu", factory, () -> {
            Ui.MENUS.add(p);
            return Api.registration(() -> Ui.MENUS.remove(p));
        });
    }

    /** Montoya InvocationType / editor context to the old context codes. */
    private static int context(ContextMenuEvent ev) {
        Optional<MessageEditorHttpRequestResponse> ed = ev.messageEditorRequestResponse();
        String t = ev.invocationType().name();
        String field = switch (t) {
            case "MESSAGE_EDITOR_REQUEST", "MESSAGE_EDITOR_RESPONSE", "MESSAGE_VIEWER_REQUEST", "MESSAGE_VIEWER_RESPONSE",
                    "SITE_MAP_TREE", "SITE_MAP_TABLE", "PROXY_HISTORY", "SCANNER_RESULTS", "INTRUDER_PAYLOAD_POSITIONS",
                    "INTRUDER_ATTACK_RESULTS", "SEARCH_RESULTS" -> "CONTEXT_" + t;
            case "PROXY_INTERCEPT" -> "CONTEXT_MESSAGE_EDITOR_REQUEST";
            default -> "CONTEXT_PROXY_HISTORY";
        };
        if (ed.isPresent() && t.equals("MESSAGE_EDITOR_REQUEST") && ed.get().selectionContext().name().equals("RESPONSE")) {
            field = "CONTEXT_MESSAGE_EDITOR_RESPONSE";
        }
        return constant("burp.IContextMenuInvocation", field);
    }

    private static Object invocation(ContextMenuEvent ev) {
        Optional<MessageEditorHttpRequestResponse> ed = ev.messageEditorRequestResponse();
        List<HttpRequestResponse> selected = ed.isPresent() ? List.of(ed.get().requestResponse()) : ev.selectedRequestResponses();
        Object[] messages = (Object[]) java.lang.reflect.Array.newInstance(cls("burp.IHttpRequestResponse"), selected.size());
        for (int i = 0; i < messages.length; i++) {
            HttpRequestResponse rr = selected.get(i);
            Msg m = new Msg();
            m.request = rr.request().toByteArray().getBytes();
            m.response = rr.hasResponse() ? rr.response().toByteArray().getBytes() : null;
            m.svc = Messages.svcOf(rr.request().httpService());
            int idx = i;
            // An edit made to the message under an open editor goes back to it.
            Object legacy = message(m);
            messages[idx] = ed.isPresent() ? editorBacked(m, ed.get()) : legacy;
        }
        int ctx = context(ev);
        int flag = toolFlag(ev.toolType().name());
        int[] bounds;
        if (ed.isPresent()) {
            var sel = ed.get().selectionOffsets();
            bounds = sel.isPresent() ? new int[] { sel.get().startIndexInclusive(), sel.get().endIndexExclusive() }
                                       : new int[] { ed.get().caretPosition(), ed.get().caretPosition() };
        } else {
            bounds = null;
        }
        return proxy("burp.IContextMenuInvocation", Api.obj()
                .on("getInputEvent", a -> null)
                .on("getToolFlag", a -> flag)
                .on("getInvocationContext", a -> (byte) ctx)
                .on("getSelectionBounds", a -> bounds)
                .on("getSelectedMessages", a -> messages.length == 0 ? null : messages)
                .on("getSelectedIssues", a -> (Object) java.lang.reflect.Array.newInstance(cls("burp.IScanIssue"), 0)));
    }

    /** A message whose setRequest / setResponse also reach the editor. */
    private static Object editorBacked(Msg m, MessageEditorHttpRequestResponse ed) {
        Api.Obj o = Api.obj();
        Object base = message(m);
        Class<?> iface = cls("burp.IHttpRequestResponse");
        for (Method mt : iface.getMethods()) {
            String n = mt.getName();
            if (n.equals("setRequest")) {
                o.on(n, a -> {
                    m.request = (byte[]) a[0];
                    ed.setRequest((HttpRequest) Messages.request(m.request, m.svc, null, HttpRequest.class));
                    return null;
                });
            } else if (n.equals("setResponse")) {
                o.on(n, a -> {
                    m.response = (byte[]) a[0];
                    if (m.response != null) ed.setResponse((HttpResponse) Messages.response(m.response, null, HttpResponse.class));
                    return null;
                });
            } else if (!n.equals("toString") && !n.equals("hashCode") && !n.equals("equals")) {
                o.on(n, a -> {
                    try { return mt.invoke(base, a); } catch (InvocationTargetException e) { throw e.getCause(); }
                });
            }
        }
        return proxy("burp.IHttpRequestResponse", o);
    }

    // ------------------------------------------------------------ helpers

    private static Object helpersObject;

    static synchronized Object helpers() {
        if (helpersObject != null) return helpersObject;
        Api.Obj o = Api.obj();
        o.on("analyzeRequest", 1, a -> a[0] instanceof byte[] b ? requestInfo(null, b) : requestInfo(unpack(a[0]).svc, unpack(a[0]).request))
         .on("makeScannerInsertionPoint", a -> scannerInsertionPoint(String.valueOf(a[0]), (byte[]) a[1],
                 ((Number) a[2]).intValue(), ((Number) a[3]).intValue()))
         .on("analyzeRequest", 2, a -> requestInfo(svcOf(a[0]), (byte[]) a[1]))
         .on("analyzeResponse", a -> responseInfo((byte[]) a[0]))
         .on("getRequestParameter", a -> {
             for (Object p : analyzeRequest(null, (byte[]) a[0]).params) if (paramName(p).equals(a[1])) return p;
             return null;
         })
         .on("urlDecode", a -> a[0] instanceof byte[] b
                 ? java.net.URLDecoder.decode(new String(b, L1), L1).getBytes(L1)
                 : java.net.URLDecoder.decode(String.valueOf(a[0]), StandardCharsets.UTF_8))
         .on("urlEncode", a -> a[0] instanceof byte[] b
                 ? legacyUrlEncode(b)
                 : new String(legacyUrlEncode(lowBytes(String.valueOf(a[0]))), L1))
         .on("base64Decode", a -> java.util.Base64.getMimeDecoder().decode(a[0] instanceof byte[] b ? b : String.valueOf(a[0]).getBytes(L1)))
         .on("base64Encode", a -> java.util.Base64.getEncoder().encodeToString(a[0] instanceof byte[] b ? b : String.valueOf(a[0]).getBytes(L1)))
         .on("stringToBytes", a -> String.valueOf(a[0]).getBytes(L1))
         .on("bytesToString", a -> new String((byte[]) a[0], L1))
         .on("indexOf", a -> Messages.find((byte[]) a[0], (byte[]) a[1], Boolean.TRUE.equals(a[2]), ((Number) a[3]).intValue(), ((Number) a[4]).intValue()))
         .on("buildHttpMessage", a -> {
             StringBuilder s = new StringBuilder();
             for (Object h : (List<?>) a[0]) s.append(h).append("\r\n");
             s.append("\r\n");
             byte[] head = s.toString().getBytes(L1);
             byte[] body = a[1] == null ? new byte[0] : (byte[]) a[1];
             byte[] out = Arrays.copyOf(head, head.length + body.length);
             System.arraycopy(body, 0, out, head.length, body.length);
             return out;
         })
         .on("buildHttpRequest", a -> {
             URL u = (URL) a[0];
             String path = u.getFile().isEmpty() ? "/" : u.getFile();
             boolean dflt = u.getPort() < 0 || u.getPort() == u.getDefaultPort();
             return ("GET " + path + " HTTP/1.1\r\nHost: " + u.getHost() + (dflt ? "" : ":" + u.getPort())
                     + "\r\nAccept: */*\r\nAccept-Language: en-US,en;q=0.5\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\nConnection: close\r\n\r\n").getBytes(L1);
         })
         .on("addParameter", a -> editParam((byte[]) a[0], a[1], 'a'))
         .on("removeParameter", a -> editParam((byte[]) a[0], a[1], 'r'))
         .on("updateParameter", a -> editParam((byte[]) a[0], a[1], 'u'))
         .on("toggleRequestMethod", a -> toggleMethod((byte[]) a[0]))
         .on("analyzeResponseVariations", a -> variations(Messages.many(a)))
         .on("analyzeResponseKeywords", a -> keywords((List<String>) a[0], Arrays.asList((Object[]) a[1])))
         .on("buildHttpService", a -> service(new Messages.Svc(String.valueOf(a[0]), ((Number) a[1]).intValue(),
                 a[2] instanceof Boolean b ? b : "https".equalsIgnoreCase(String.valueOf(a[2])))))
         .on("buildParameter", a -> parameter(String.valueOf(a[0]), String.valueOf(a[1]), ((Number) a[2]).byteValue(), -1, -1, -1, -1))
         .on("buildHeader", a -> proxy("burp.IHttpHeader", Api.obj()
                 .on("getName", x -> a[0]).on("getValue", x -> a[1]).text(a[0] + ": " + a[1])));
        helpersObject = proxy("burp.IExtensionHelpers", o);
        return helpersObject;
    }

    /** IResponseVariations over the bridge's attribute extraction. Attribute
     *  names are the lower-case forms of the Montoya AttributeType names. */
    @SuppressWarnings("unchecked")
    private static Object variations(List<Object> initial) {
        List<java.util.Map<burp.api.montoya.http.message.responses.analysis.AttributeType, Object>> seen = new ArrayList<>();
        Runnable[] noop = {};
        Api.Obj[] self = new Api.Obj[1];
        Api.Obj o = Api.obj();
        java.util.function.Consumer<Object[]> add = rs -> {
            for (Object r : rs) {
                if (r instanceof byte[] b) seen.add(VariationAnalysis.attributesOf((HttpResponse) Messages.response(b, null, HttpResponse.class)));
            }
        };
        for (Object r : initial) {
            if (r instanceof Object[] arr) add.accept(arr); else add.accept(new Object[] { r });
        }
        o.on("updateWith", a -> { synchronized (seen) { for (Object x : a) { if (x instanceof Object[] arr) add.accept(arr); else add.accept(new Object[] { x }); } } return null; })
         .on("getVariantAttributes", a -> { synchronized (seen) { return attributeNames(seen, true); } })
         .on("getInvariantAttributes", a -> { synchronized (seen) { return attributeNames(seen, false); } })
         .on("getAttributeValue", a -> {
             synchronized (seen) {
                 var t = burp.api.montoya.http.message.responses.analysis.AttributeType.valueOf(String.valueOf(a[0]).toUpperCase(Locale.ROOT));
                 Object v = seen.get(((Number) a[1]).intValue()).get(t);
                 return v == null ? 0 : v instanceof Number n ? n.intValue() : v.hashCode();
             }
         });
        return proxy("burp.IResponseVariations", o);
    }

    private static List<String> attributeNames(List<java.util.Map<burp.api.montoya.http.message.responses.analysis.AttributeType, Object>> seen, boolean variant) {
        List<String> out = new ArrayList<>();
        if (seen.isEmpty()) return out;
        for (var t : burp.api.montoya.http.message.responses.analysis.AttributeType.values()) {
            Object first = seen.get(0).get(t);
            boolean differs = false;
            for (var m : seen) differs |= !java.util.Objects.equals(first, m.get(t));
            if (differs == variant) out.add(t.name().toLowerCase(Locale.ROOT));
        }
        return out;
    }

    /** IResponseKeywords: case-insensitive, non-overlapping counts over the whole response. */
    private static Object keywords(List<String> words, List<Object> initial) {
        List<int[]> counts = new ArrayList<>();
        java.util.function.Consumer<Object> add = r -> {
            if (!(r instanceof byte[] b)) return;
            String folded = new String(b, L1).toLowerCase(Locale.ROOT);
            int[] c = new int[words.size()];
            for (int i = 0; i < c.length; i++) {
                String k = words.get(i).toLowerCase(Locale.ROOT);
                if (k.isEmpty()) continue;
                for (int at = folded.indexOf(k); at >= 0; at = folded.indexOf(k, at + k.length())) c[i]++;
            }
            counts.add(c);
        };
        for (Object r : initial) add.accept(r);
        Api.Obj o = Api.obj();
        o.on("updateWith", a -> { synchronized (counts) { for (Object x : a) { if (x instanceof Object[] arr) for (Object y : arr) add.accept(y); else add.accept(x); } } return null; })
         .on("getVariantKeywords", a -> { synchronized (counts) { return keywordNames(words, counts, true); } })
         .on("getInvariantKeywords", a -> { synchronized (counts) { return keywordNames(words, counts, false); } })
         .on("getKeywordCount", a -> { synchronized (counts) { return counts.get(((Number) a[1]).intValue())[words.indexOf(String.valueOf(a[0]))]; } });
        return proxy("burp.IResponseKeywords", o);
    }

    private static List<String> keywordNames(List<String> words, List<int[]> counts, boolean variant) {
        List<String> out = new ArrayList<>();
        if (counts.isEmpty()) return out;
        for (int i = 0; i < words.size(); i++) {
            boolean differs = false;
            for (int[] c : counts) differs |= c[i] != counts.get(0)[i];
            if (differs == variant) out.add(words.get(i));
        }
        return out;
    }

    private static List<String> headerLines(byte[] raw) {
        String head = new String(raw, 0, Math.min(raw.length, headEnd(raw)), L1);
        List<String> out = new ArrayList<>();
        for (String l : head.split("\r?\n")) if (!l.isEmpty() || out.isEmpty()) out.add(l);
        return out;
    }

    /** Index of the blank line that ends the headers (message length when none). */
    private static int headEnd(byte[] b) {
        for (int i = 0; i + 1 < b.length; i++) {
            if (b[i] == '\n' && b[i + 1] == '\n') return i;
            if (i + 3 < b.length && b[i] == '\r' && b[i + 1] == '\n' && b[i + 2] == '\r' && b[i + 3] == '\n') return i;
        }
        return b.length;
    }

    private static int bodyOffset(byte[] b) {
        int e = headEnd(b);
        if (e >= b.length) return b.length;
        return e + (b[e] == '\r' ? 4 : 2);
    }

    private static final class ReqInfo {
        List<Object> params;
    }

    private static ReqInfo analyzeRequest(Messages.Svc svc, byte[] raw) {
        ReqInfo ri = new ReqInfo();
        ri.params = parametersOf(raw, svc == null ? new Messages.Svc("", 80, false) : svc);
        return ri;
    }

    private static List<Object> parametersOf(byte[] raw, Messages.Svc svc) {
        HttpRequest req = (HttpRequest) Messages.request(raw, svc, null, HttpRequest.class);
        List<Object> out = new ArrayList<>();
        int body = bodyOffset(raw);
        int lineEnd = 0;
        while (lineEnd < raw.length && raw[lineEnd] != '\n') lineEnd++;
        for (ParsedHttpParameter p : req.parameters()) {
            byte type = typeByte(p.type());
            String kv = p.name() + "=" + p.value();
            int from, to;
            switch (p.type()) {
                case URL -> { from = 0; to = lineEnd; }
                case BODY, JSON, XML, XML_ATTRIBUTE, MULTIPART_ATTRIBUTE -> { from = body; to = raw.length; }
                default -> { from = 0; to = body; }
            }
            int at = Messages.find(raw, kv.getBytes(L1), true, from, to);
            if (at < 0) at = Messages.find(raw, p.name().getBytes(L1), true, from, to);
            int ns = at, ne = at < 0 ? -1 : at + p.name().length();
            int vs = at < 0 ? -1 : ne + 1, ve = at < 0 ? -1 : vs + p.value().length();
            out.add(parameter(p.name(), p.value(), type, ns, ne, vs, ve));
        }
        return out;
    }

    private static byte typeByte(HttpParameterType t) {
        return (byte) constant("burp.IParameter", switch (t) {
            case URL -> "PARAM_URL";
            case BODY -> "PARAM_BODY";
            case COOKIE -> "PARAM_COOKIE";
            case XML -> "PARAM_XML";
            case XML_ATTRIBUTE -> "PARAM_XML_ATTR";
            case MULTIPART_ATTRIBUTE -> "PARAM_MULTIPART_ATTR";
            case JSON -> "PARAM_JSON";
        });
    }

    private static HttpParameterType typeOf(byte b) {
        for (HttpParameterType t : HttpParameterType.values()) if (typeByte(t) == b) return t;
        throw new IllegalArgumentException("unknown parameter type " + b);
    }

    private static Object parameter(String name, String value, byte type, int ns, int ne, int vs, int ve) {
        return proxy("burp.IParameter", Api.obj()
                .on("getType", a -> type).on("getName", a -> name).on("getValue", a -> value)
                .on("getNameStart", a -> ns).on("getNameEnd", a -> ne)
                .on("getValueStart", a -> vs).on("getValueEnd", a -> ve)
                .text(name + "=" + value));
    }

    private static String paramName(Object p) { return invokeString(p, "getName"); }

    private static String paramValue(Object p) { return invokeString(p, "getValue"); }

    private static String invokeString(Object o, String m) {
        try { return (String) cls("burp.IParameter").getMethod(m).invoke(o); } catch (ReflectiveOperationException e) { throw new IllegalStateException(e); }
    }

    private static byte[] editParam(byte[] raw, Object legacyParam, char mode) {
        try {
            Class<?> c = cls("burp.IParameter");
            String name = (String) c.getMethod("getName").invoke(legacyParam);
            String value = (String) c.getMethod("getValue").invoke(legacyParam);
            byte type = (Byte) c.getMethod("getType").invoke(legacyParam);
            HttpRequest req = (HttpRequest) Messages.request(raw, new Messages.Svc("", 80, false), null, HttpRequest.class);
            var hp = Messages.parameter(name, value, typeOf(type));
            HttpRequest out = switch (mode) {
                case 'a' -> req.withAddedParameters(hp);
                // Burp's updateParameter adds a missing parameter (Param Miner's
                // bulk guess relies on that), and moves an updated parameter to
                // the end; Montoya's update does neither (#631, #1018).
                case 'u' -> req.hasParameter(name, typeOf(type))
                        ? req.withRemovedParameters(hp).withAddedParameters(hp)
                        : req.withAddedParameters(hp);
                default -> req.withRemovedParameters(hp);
            };
            return out.toByteArray().getBytes();
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] toggleMethod(byte[] raw) {
        HttpRequest req = (HttpRequest) Messages.request(raw, new Messages.Svc("", 80, false), null, HttpRequest.class);
        if (req.method().equalsIgnoreCase("GET")) {
            String q = req.query();
            return req.withMethod("POST").withPath(req.pathWithoutQuery())
                    .withUpdatedHeader("Content-Type", "application/x-www-form-urlencoded")
                    .withBody(q).toByteArray().getBytes();
        }
        String body = req.bodyToString();
        return req.withMethod("GET").withPath(req.pathWithoutQuery() + (body.isEmpty() ? "" : "?" + body))
                .withRemovedHeader("Content-Type").withRemovedHeader("Content-Length")
                .withBody("").toByteArray().getBytes();
    }

    private static Object requestInfo(Messages.Svc svc, byte[] raw) {
        Messages.Svc s = svc == null ? new Messages.Svc("", 80, false) : svc;
        HttpRequest req = (HttpRequest) Messages.request(raw, s, null, HttpRequest.class);
        return proxy("burp.IRequestInfo", Api.obj()
                .on("getMethod", a -> req.method())
                .on("getUrl", a -> new URL(req.url()))
                .on("getHeaders", a -> headerLines(raw))
                .on("getParameters", a -> parametersOf(raw, s))
                .on("getBodyOffset", a -> bodyOffset(raw))
                .on("getContentType", a -> (byte) constant("burp.IRequestInfo", switch (req.contentType().name()) {
                    case "URL_ENCODED" -> "CONTENT_TYPE_URL_ENCODED";
                    case "MULTIPART" -> "CONTENT_TYPE_MULTIPART";
                    case "XML" -> "CONTENT_TYPE_XML";
                    case "JSON" -> "CONTENT_TYPE_JSON";
                    case "NONE" -> "CONTENT_TYPE_NONE";
                    default -> "CONTENT_TYPE_UNKNOWN";
                })));
    }

    private static Object responseInfo(byte[] raw) {
        HttpResponse resp = (HttpResponse) Messages.response(raw, null, HttpResponse.class);
        return proxy("burp.IResponseInfo", Api.obj()
                .on("getHeaders", a -> headerLines(raw))
                .on("getBodyOffset", a -> bodyOffset(raw))
                .on("getStatusCode", a -> resp.statusCode())
                .on("getCookies", a -> cookies(raw))
                .on("getStatedMimeType", a -> statedMime(raw))
                .on("getInferredMimeType", a -> statedMime(raw)));
    }

    private static String statedMime(byte[] raw) {
        Messages.Raw r = Messages.Raw.parse(raw);
        String ct = r.value("Content-Type");
        if (ct == null) return "";
        int semi = ct.indexOf(';');
        String t = (semi < 0 ? ct : ct.substring(0, semi)).trim().toLowerCase(Locale.ROOT);
        return switch (t) {
            case "text/html" -> "HTML";
            case "application/json", "text/json" -> "JSON";
            case "application/xml", "text/xml" -> "XML";
            case "text/plain" -> "text";
            case "text/css" -> "CSS";
            case "application/javascript", "text/javascript", "application/x-javascript" -> "script";
            default -> t.startsWith("image/") ? t.substring(6).toUpperCase(Locale.ROOT) : "";
        };
    }

    private static List<Object> cookies(byte[] raw) {
        List<Object> out = new ArrayList<>();
        for (String[] h : Messages.Raw.parse(raw).headers) {
            if (!h[0].equalsIgnoreCase("Set-Cookie")) continue;
            try {
                for (java.net.HttpCookie c : java.net.HttpCookie.parse(h[1])) {
                    long age = c.getMaxAge();
                    java.util.Date exp = age < 0 ? null : new java.util.Date(System.currentTimeMillis() + age * 1000);
                    out.add(proxy("burp.ICookie", Api.obj()
                            .on("getName", a -> c.getName()).on("getValue", a -> c.getValue())
                            .on("getDomain", a -> c.getDomain()).on("getPath", a -> c.getPath())
                            .on("getExpiration", a -> exp)));
                }
            } catch (IllegalArgumentException ignored) { /* malformed Set-Cookie */ }
        }
        return out;
    }
}
