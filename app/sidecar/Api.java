// Api.java: the dynamic-proxy helper every bridged Montoya interface is
// built with. A method the bridge implements is looked up by name (and by
// name/argument-count where overloads differ); a default method of the
// interface runs its own body; anything else fails with
// UnsupportedOperationException("<Interface>.<method> is not supported by
// WebProbe"), reported once on the extension's error output.

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

final class Api {
    private Api() {}

    /** One implemented method: the arguments (never null) to the result. */
    interface Impl {
        Object call(Object[] a) throws Throwable;
    }

    /** An implemented method that also sees its own object and proxy, for
     *  builder-style interfaces whose later calls read earlier state
     *  (RequestOptions.withHttpMode(...), RequestExecutionEngine.queue). */
    interface ImplP {
        Object call(Obj self, Object proxy, Object[] a) throws Throwable;
    }

    /** Unsupported calls already reported (each is logged once). */
    static final Set<String> REPORTED = ConcurrentHashMap.newKeySet();

    static UnsupportedOperationException unsupported(String iface, String method) {
        String msg = iface + "." + method + " is not supported by WebProbe";
        if (REPORTED.add(msg)) Logs.error(msg);
        return new UnsupportedOperationException(msg);
    }

    /** Builder for one proxied object. */
    static final class Obj {
        final Map<String, Impl> impl = new HashMap<>();
        final Map<String, ImplP> implP = new HashMap<>();
        Object state;
        String text;

        /** Implement `name` for every arity. */
        Obj on(String name, Impl f) { impl.put(name, f); return this; }

        /** Implement `name` for one arity only (overloads that differ). */
        Obj on(String name, int arity, Impl f) { impl.put(name + "/" + arity, f); return this; }

        /** Implement `name` with the proxy-aware handler (builder objects). */
        Obj onP(String name, ImplP f) { implP.put(name, f); return this; }

        Obj onP(String name, int arity, ImplP f) { implP.put(name + "/" + arity, f); return this; }

        /** Implement the overload of `name` whose first parameter is `type`
         *  (overloads a null argument cannot tell apart). */
        Obj on(String name, Class<?> type, Impl f) { impl.put(name + "#" + type.getName(), f); return this; }

        /** Attach builder state, read back from a built proxy by stateOf. */
        Obj state(Object s) { state = s; return this; }

        Obj text(String t) { text = t; return this; }

        <T> T as(Class<T> iface) {
            return iface.cast(make(new Class<?>[] { iface }, this));
        }

        Object as(Class<?>... ifaces) {
            return make(ifaces, this);
        }
    }

    static Obj obj() { return new Obj(); }

    static final class Handler implements InvocationHandler {
        final Obj o;
        final String name;

        Handler(Obj o, String name) { this.o = o; this.name = name; }

        public Object invoke(Object proxy, Method m, Object[] args) throws Throwable {
            Object[] a = args == null ? new Object[0] : args;
            ImplP fp = o.implP.get(m.getName() + "/" + a.length);
            if (fp == null) fp = o.implP.get(m.getName());
            if (fp != null) return fp.call(o, proxy, a);
            Impl f = m.getParameterCount() > 0 ? o.impl.get(m.getName() + "#" + m.getParameterTypes()[0].getName()) : null;
            if (f == null) f = o.impl.get(m.getName() + "/" + a.length);
            if (f == null) f = o.impl.get(m.getName());
            if (f != null) return f.call(a);
            switch (m.getName()) {
                case "toString":
                    if (a.length == 0) return o.text != null ? o.text : name;
                    break;
                case "hashCode":
                    if (a.length == 0) return System.identityHashCode(proxy);
                    break;
                case "equals":
                    if (a.length == 1) return proxy == a[0];
                    break;
                default:
                    break;
            }
            if (m.isDefault()) return InvocationHandler.invokeDefault(proxy, m, args);
            throw unsupported(declaringName(m, name), m.getName());
        }
    }

    static Object make(Class<?>[] ifaces, Obj o) {
        String name = ifaces[0].getSimpleName();
        return Proxy.newProxyInstance(Api.class.getClassLoader(), ifaces, new Handler(o, name));
    }

    /** The builder state attached to a proxy built by make(), or null. */
    static Object stateOf(Object proxy) {
        if (proxy != null && Proxy.isProxyClass(proxy.getClass())) {
            InvocationHandler h = Proxy.getInvocationHandler(proxy);
            if (h instanceof Handler hh) return hh.o.state;
        }
        return null;
    }

    private static String declaringName(Method m, String fallback) {
        Class<?> c = m.getDeclaringClass();
        return c == Object.class ? fallback : c.getSimpleName();
    }

    /** A Registration whose deregister() runs `onDeregister`. */
    static Object registration(Runnable onDeregister) {
        boolean[] live = { true };
        return obj()
                .on("isRegistered", a -> live[0])
                .on("deregister", a -> { if (live[0]) { live[0] = false; onDeregister.run(); } return null; })
                .as(burp.api.montoya.core.Registration.class);
    }
}
