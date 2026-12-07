import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Collection;

/**
 * Prints what a class of burpsuite.jar holds in its static fields once the class is loaded, and
 * decodes strings through the class's own private a(int, int).
 *
 * The decompiled tree has neither: its files start with "[zkm-stripped] dead ZKM scaffolding
 * removed (ciphertext arrays, a(int,int) decoder, static initialiser)", so a byte[][] of patterns
 * or a List of suffixes built in the static initialiser is simply absent there. Loading the class
 * runs the initialiser; nothing of Burp is started.
 *
 * Build and run with Burp's own JRE, against the jar the class names belong to:
 *
 *   JRE=/opt/BurpSuite/jre/bin
 *   $JRE/javac -d /tmp/rs re/tools/RuntimeStatics.java
 *   $JRE/java --add-opens java.base/java.util=ALL-UNNAMED -Djava.awt.headless=true \
 *       -cp /root/burp-re/in/burpsuite.jar:/tmp/rs RuntimeStatics burp.Zebr
 *   $JRE/java ... RuntimeStatics burp.Zx8l -14821 18843     (pairs of a(int, int) arguments)
 *
 * Class names are per build (ZKM renames them): burp.Zxxx from the decompiled tree is build 51467,
 * /root/burp-re/in/burpsuite.jar.
 */
public class RuntimeStatics {
    /** Objects being printed, by identity: a value that contains itself is named, not followed. */
    static final java.util.Set<Object> OPEN = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());

    static String show(Object o, int depth) throws Exception {
        if (o == null) return "null";
        if (o instanceof String || o instanceof Number || o instanceof Boolean || o instanceof Character) return leaf(o);
        if (!OPEN.add(o)) return "<" + o.getClass().getSimpleName() + " again>";
        try {
            return open(o, depth);
        } finally {
            OPEN.remove(o);
        }
    }

    static String leaf(Object o) {
        return o instanceof String s ? '"' + s.replace("\n", "\\n") + '"' : String.valueOf(o);
    }

    static String open(Object o, int depth) throws Exception {
        if (o instanceof byte[] b) return "b\"" + new String(b, "ISO-8859-1").replace("\n", "\\n") + '"';
        if (o.getClass().isEnum()) return String.valueOf(o);
        if (o.getClass().isArray() && o.getClass().getComponentType().isPrimitive()) {
            StringBuilder sb = new StringBuilder(o.getClass().getComponentType() + "[");
            for (int i = 0; i < java.lang.reflect.Array.getLength(o); i++) sb.append(java.lang.reflect.Array.get(o, i)).append(", ");
            return sb.append(']').toString();
        }
        if (o instanceof Object[] arr) {
            StringBuilder sb = new StringBuilder("[");
            for (Object e : arr) sb.append(show(e, depth + 1)).append(", ");
            return sb.append(']').toString();
        }
        if (o instanceof java.util.Map<?, ?> map) {
            StringBuilder sb = new StringBuilder("(" + map.size() + ") {");
            for (java.util.Map.Entry<?, ?> e : map.entrySet()) {
                sb.append("\n    ").append(show(e.getKey(), depth + 1)).append(" -> ").append(show(e.getValue(), depth + 1));
            }
            return sb.append("\n  }").toString();
        }
        if (o instanceof Collection<?> col) {
            StringBuilder sb = new StringBuilder("(" + col.size() + ") [");
            for (Object e : col) sb.append("\n    ").append(show(e, depth + 1));
            return sb.append("\n  ]").toString();
        }
        if (depth > 4) return o.getClass().getSimpleName();
        StringBuilder sb = new StringBuilder(o.getClass().getSimpleName() + "{");
        for (Class<?> c = o.getClass(); c != null && c != Object.class; c = c.getSuperclass()) {
            for (Field f : c.getDeclaredFields()) {
                if (Modifier.isStatic(f.getModifiers())) continue;
                try {
                    f.setAccessible(true);
                    sb.append(f.getName()).append('=').append(show(f.get(o), depth + 1)).append(' ');
                } catch (RuntimeException e) {
                    sb.append(f.getName()).append("=? ");
                }
            }
        }
        return sb.append('}').toString();
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            System.err.println("usage: RuntimeStatics <class> [<int> <int>]...");
            System.exit(2);
        }
        Class<?> c = Class.forName(args[0], true, RuntimeStatics.class.getClassLoader());
        if (args.length == 1) {
            for (Field f : c.getDeclaredFields()) {
                if (!Modifier.isStatic(f.getModifiers())) continue;
                f.setAccessible(true);
                Object v = f.get(null);
                // ZKM's decoder tables (String[] a and b) are noise; any other a or b is kept.
                boolean decoderTable = v instanceof String[] && (f.getName().equals("a") || f.getName().equals("b"));
                if (v == null || decoderTable) continue;
                System.out.println(f.getName() + " = " + show(v, 0));
            }
            return;
        }
        Method decode = c.getDeclaredMethod("a", int.class, int.class);
        decode.setAccessible(true);
        for (int i = 1; i + 1 < args.length; i += 2) {
            Object s = decode.invoke(null, Integer.parseInt(args[i]), Integer.parseInt(args[i + 1]));
            System.out.println("a(" + args[i] + ", " + args[i + 1] + ") = " + show(s, 0));
        }
    }
}
