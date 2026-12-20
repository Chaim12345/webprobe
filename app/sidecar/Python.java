// Python.java: Python (Jython) legacy extensions (roadmap review R-13,
// decision Q-PY-RUBY). As in Burp, the user points at a Jython standalone
// JAR of their choice; WebProbe neither bundles nor downloads Jython.
// The .py file runs in a Jython interpreter whose class loader sees the
// bridge's class path (so `from burp import IBurpExtender` resolves to the
// burp.* interfaces there), then its BurpExtender class is instantiated and
// handed to the legacy shim as a Java object.

import java.io.File;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.Properties;

final class Python {
    private Python() {}

    /** Load `pyFile` with the Jython JAR `jythonJar` (and `modulesDir` on
     *  sys.path when set), returning the BurpExtender instance as the
     *  legacy entry interface. The loader becomes the legacy shim's. */
    static Object load(String pyFile, String jythonJar, String modulesDir) throws Throwable {
        if (jythonJar == null || jythonJar.isEmpty()) {
            throw new IllegalStateException("To use Python extensions, set the location of the Jython standalone JAR in the extension settings (Python environment)");
        }
        File jar = new File(jythonJar);
        if (!jar.isFile()) throw new IllegalStateException("the Jython standalone JAR was not found: " + jythonJar);
        URLClassLoader cl = new URLClassLoader(new URL[] { jar.toURI().toURL() }, MontoyaBridge.class.getClassLoader());
        Legacy.loader = cl;
        Thread.currentThread().setContextClassLoader(cl);
        Class<?> entry = Legacy.cls(Legacy.ENTRY_INTERFACE);
        if (entry == null) {
            throw new IllegalStateException("the legacy burp.* interfaces are not on the class path: use a Burp JAR as the Montoya API JAR, or put one in the Java library folder");
        }
        Class<?> sys = Class.forName("org.python.core.PySystemState", true, cl);
        Class<?> interpC = Class.forName("org.python.util.PythonInterpreter", true, cl);
        Class<?> pyObject = Class.forName("org.python.core.PyObject", true, cl);
        Properties props = new Properties();
        // No site import or package cache in a user directory: the
        // standalone JAR carries its own Lib, and Java classes are found
        // through the class loader.
        props.setProperty("python.import.site", "false");
        props.setProperty("python.cachedir.skip", "true");
        props.setProperty("python.console.encoding", "UTF-8");
        sys.getMethod("initialize", Properties.class, Properties.class, String[].class, ClassLoader.class)
                .invoke(null, System.getProperties(), props, new String[] { pyFile }, cl);
        Object interp = interpC.getConstructor().newInstance();
        Method exec = interpC.getMethod("exec", String.class);
        String dir = new File(pyFile).getAbsoluteFile().getParent();
        StringBuilder path = new StringBuilder("import sys\n");
        for (String p : new String[] { dir, modulesDir }) {
            if (p != null && !p.isEmpty()) path.append("sys.path.append(").append(pyString(p)).append(")\n");
        }
        call(() -> exec.invoke(interp, path.toString()));
        call(() -> interpC.getMethod("execfile", String.class).invoke(interp, pyFile));
        Object cls = interpC.getMethod("get", String.class).invoke(interp, "BurpExtender");
        if (cls == null) throw new IllegalStateException(pyFile + " defines no BurpExtender class");
        Object inst = call(() -> pyObject.getMethod("__call__").invoke(cls));
        Object java = pyObject.getMethod("__tojava__", Class.class).invoke(inst, entry);
        if (!entry.isInstance(java)) {
            throw new IllegalStateException("BurpExtender in " + pyFile + " does not implement " + Legacy.ENTRY_INTERFACE);
        }
        return java;
    }

    interface Step { Object run() throws Exception; }

    /** A reflective call with the Python error (not the wrapper) thrown. */
    static Object call(Step s) throws Throwable {
        try {
            return s.run();
        } catch (InvocationTargetException e) {
            throw e.getCause();
        }
    }

    /** A Python string literal for `s`. */
    static String pyString(String s) {
        StringBuilder b = new StringBuilder("u'");
        for (char c : s.toCharArray()) {
            if (c == '\\' || c == '\'') b.append('\\');
            if (c == '\n') { b.append("\\n"); continue; }
            b.append(c);
        }
        return b.append('\'').toString();
    }
}
