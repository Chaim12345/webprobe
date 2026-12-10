import java.lang.reflect.*;
import java.nio.file.*;
import java.util.*;

public class SniffProbe {
    static Object stat(String cls, String m) {
        try { Method x = Class.forName("burp." + cls).getDeclaredMethod(m); x.setAccessible(true); Object v = x.invoke(null); return v == null ? "null" : (v.getClass().isArray() ? "array" : v); }
        catch (Throwable t) { return "ERR " + t; }
    }
    public static void main(String[] a) throws Exception {
        String[][] g = { {"Zu7m","ZH"},{"Zps9","Zg"},{"Zps9","ZO"},{"Zb1e","ZD"},{"Zb40","Zg"},{"Zcec","Zc"},{"Zb6w","Za"},{"Zsc2","ZT"},{"Zmlg","Zp"},{"Zpa","ZL"},{"Zmb7","Zi"},{"Zuir","Ze"},{"Zbmr","ZD"},{"Zijy","ZY"},{"Zwo5","Zw"},{"Zcig","Zo"} };
        for (String[] s : g) System.out.println("PRED " + s[0] + "." + s[1] + " = " + stat(s[0], s[1]));
        try { Method x = Class.forName("com.google.protobuf.Zfw").getDeclaredMethod("Zo"); System.out.println("PRED Zfw.Zo = " + x.invoke(null)); } catch (Throwable t) { System.out.println("PRED Zfw ERR " + t); }
        Method dec = Class.forName("burp.Zh16").getDeclaredMethod("a", int.class, int.class); dec.setAccessible(true);
        for (String p : a[0].split(";")) { if (p.isEmpty()) continue; String[] q = p.split(","); System.out.println("H16 " + p + " = " + dec.invoke(null, Integer.parseInt(q[0]), Integer.parseInt(q[1]))); }
        Field f = Class.forName("burp.Zgzl").getDeclaredField("Zf"); f.setAccessible(true);
        System.out.println("GZL " + new String((byte[]) f.get(null), "ISO-8859-1"));
        Method sniff = Class.forName("burp.Zbel").getDeclaredMethod("Zv", byte[].class, int.class);
        if (a.length > 1) for (String line : Files.readAllLines(Paths.get(a[1]))) {
            byte[] b = Base64.getDecoder().decode(line);
            Object r; try { r = sniff.invoke(null, b, 0); } catch (InvocationTargetException e) { r = "EXC " + e.getCause(); }
            System.out.println("S " + r);
        }
    }
}
