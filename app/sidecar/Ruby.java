// Ruby.java: Ruby (JRuby) legacy extensions (UG-19, decision Q-PY-RUBY). As
// in Burp, the user points at a complete JRuby JAR of their choice; WebProbe
// neither bundles nor downloads JRuby. The .rb file runs in a JRuby container
// whose class loader sees the bridge's class path, then its BurpExtender class
// is instantiated and handed to the legacy shim as a Java object.

import java.io.File;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.List;

final class Ruby {
    private Ruby() {}

    /** Load `rbFile` with the JRuby JAR `jrubyJar`, returning the BurpExtender
     *  instance as the legacy entry interface. The loader becomes the legacy
     *  shim's. */
    static Object load(String rbFile, String jrubyJar) throws Throwable {
        if (jrubyJar == null || jrubyJar.isEmpty()) {
            throw new IllegalStateException("To use Ruby extensions, set the location of the JRuby JAR in the extension settings (Ruby environment)");
        }
        File jar = new File(jrubyJar);
        if (!jar.isFile()) throw new IllegalStateException("the JRuby JAR was not found: " + jrubyJar);
        URLClassLoader cl = new URLClassLoader(new URL[] { jar.toURI().toURL() }, MontoyaBridge.class.getClassLoader());
        Legacy.loader = cl;
        Thread.currentThread().setContextClassLoader(cl);
        Class<?> entry = Legacy.cls(Legacy.ENTRY_INTERFACE);
        if (entry == null) {
            throw new IllegalStateException("the legacy burp.* interfaces are not on the class path: use a Burp JAR as the Montoya API JAR, or put one in the Java library folder");
        }
        Class<?> scope = Class.forName("org.jruby.embed.LocalContextScope", true, cl);
        Class<?> containerC = Class.forName("org.jruby.embed.ScriptingContainer", true, cl);
        Class<?> pathType = Class.forName("org.jruby.embed.PathType", true, cl);
        // One runtime for every thread: callbacks come in on other threads
        // than the one that loads the file.
        Object ruby = containerC.getConstructor(scope).newInstance(constant(scope, "SINGLETON"));
        containerC.getMethod("setClassLoader", ClassLoader.class).invoke(ruby, cl);
        File file = new File(rbFile).getAbsoluteFile();
        containerC.getMethod("setLoadPaths", List.class).invoke(ruby, List.of(file.getParent()));
        Python.call(() -> containerC.getMethod("runScriptlet", pathType, String.class)
                .invoke(ruby, constant(pathType, "ABSOLUTE"), file.getPath()));
        Object made = Python.call(() -> containerC.getMethod("runScriptlet", String.class)
                .invoke(ruby, "defined?(BurpExtender) ? BurpExtender.new : nil"));
        if (made == null) throw new IllegalStateException(rbFile + " defines no BurpExtender class");
        if (!entry.isInstance(made)) {
            throw new IllegalStateException("BurpExtender in " + rbFile + " does not include " + Legacy.ENTRY_INTERFACE);
        }
        return made;
    }

    static Object constant(Class<?> type, String name) throws Exception {
        return type.getField(name).get(null);
    }
}
