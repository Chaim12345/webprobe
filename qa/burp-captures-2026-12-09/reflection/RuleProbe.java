import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
public class RuleProbe {
  static String show(byte[] b) { StringBuilder s = new StringBuilder(); for (byte x : b) { int c = x & 0xff; if (c < 0x20 || c >= 0x7f) s.append(String.format("\\x%02x", c)); else s.append((char) c); } return s.toString(); }
  static String[] arr(String cls, String field) throws Exception { Field f = Class.forName(cls).getDeclaredField(field); f.setAccessible(true); return (String[]) f.get(null); }
  static String call(String cls, String m, byte[] in) throws Exception { Method x = Class.forName(cls).getDeclaredMethod(m, byte[].class); x.setAccessible(true); try { Object r = x.invoke(null, (Object) in); return r instanceof byte[] ? show((byte[]) r) : String.valueOf(r); } catch (InvocationTargetException e) { return "EXC " + e.getCause(); } }
  public static void main(String[] a) throws Exception {
    String[] dl = arr("burp.Zel_", "Za");
    String[] dm = {"Zw","Zz","ZQ","Zt"};
    String[] dv = {"YW Jj", "YWJj\nZA==", "YW-_", "&#65&#x42;&#0;&#300;&AMP;&lt", "%61%3c%26%e9+x", "a%2Bb%zz%4", "&#97;&lt;&amp;&#xe9;&quot;&apos;&gt;&nbsp;&bogus;&#x;", "YTwm6Q==", "YTwm6Q", "QSB6OSci", "!!", "613c26e9", "61ZZ3", "6"};
    for (int i = 0; i < dm.length; i++) { System.out.println("### DECODE " + i + "\t" + dl[i] + "\t" + dm[i]); for (String v : dv) System.out.println("V\t" + v + "\t" + call("net.portswigger.Zsh", dm[i], v.getBytes(StandardCharsets.ISO_8859_1))); }
    String[] cl = arr("burp.Zfl2", "ZA");
    String[] cm = {"Zh","Zz","Zk","ZF"};
    String[] cv = {"hello World aBc", "ÉCOLE éte", "x1 y2-Z3_q"};
    for (int i = 0; i < cm.length; i++) {
      System.out.println("### CASE " + i + "\t" + cl[i] + "\t" + cm[i]);
      for (String v : cv) { Method cp = Class.forName("net.portswigger.Zru").getDeclaredMethod("Zp", byte[].class); cp.setAccessible(true); byte[] b = (byte[]) cp.invoke(null, (Object) v.getBytes(StandardCharsets.ISO_8859_1)); Method m = Class.forName("net.portswigger.Zru").getDeclaredMethod(cm[i], byte[].class); m.setAccessible(true); m.invoke(null, (Object) b); System.out.println("V\t" + v + "\t" + show(b)); }
    }
    Object reg = null; Class<?> bm = Class.forName("burp.Zbmn"); for (Field f : bm.getDeclaredFields()) if (Modifier.isStatic(f.getModifiers()) && f.getType() == bm) { f.setAccessible(true); reg = f.get(null); }
    Method lst = bm.getDeclaredMethod("Zr"); lst.setAccessible(true);
    System.out.println("### HASH_ALGOS\t" + lst.invoke(reg));
  }
}
