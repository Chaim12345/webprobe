import java.lang.reflect.*;
public class EchoProbe {
  static String show(Object o) {
    if (o == null) return "null";
    if (o instanceof String s) return esc(s);
    if (o instanceof byte[] b) return esc(new String(b, java.nio.charset.StandardCharsets.ISO_8859_1));
    if (o.getClass().isArray()) { StringBuilder sb = new StringBuilder("["); int n = Array.getLength(o); for (int i = 0; i < n; i++) { if (i > 0) sb.append(", "); sb.append(show(Array.get(o, i))); } return sb.append("]").toString(); }
    return o.getClass().getName();
  }
  static String esc(String s) { StringBuilder sb = new StringBuilder("\""); for (char c : s.toCharArray()) { if (c < 0x20 || c > 0x7e) sb.append(String.format("\\x%02x", (int) c)); else sb.append(c); } return sb.append("\"").toString(); }
  public static void main(String[] a) throws Exception {
    Class<?> c = Class.forName("burp.Zx8l");
    for (Field f : c.getDeclaredFields()) {
      if (!Modifier.isStatic(f.getModifiers())) continue;
      Class<?> t = f.getType();
      if (!(t == String.class || t.isArray())) continue;
      f.setAccessible(true);
      System.out.println(f.getName() + " : " + t.getSimpleName() + " = " + show(f.get(null)));
    }
  }
}
