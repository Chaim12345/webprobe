import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
public class EdgeProbe {
  static String show(byte[] b) { StringBuilder s = new StringBuilder(); for (byte x : b) { int c = x & 0xff; if (c < 0x20 || c >= 0x7f) s.append(String.format("\\x%02x", c)); else s.append((char) c); } return s.toString(); }
  static String call(String m, String in) throws Exception { Method x = Class.forName("net.portswigger.Zsh").getDeclaredMethod(m, byte[].class); x.setAccessible(true); try { return show((byte[]) x.invoke(null, (Object) in.getBytes(StandardCharsets.ISO_8859_1))); } catch (InvocationTargetException e) { return "EXC " + e.getCause().getMessage(); } }
  public static void main(String[] a) throws Exception {
    String[] html = {"&copy;","&reg;","&eacute;","&hellip;","&euro;","&Lt;","&NBSP;","&Quot;","&APOS;","&#;","&#x1F600;","&#X41;","&#65 ;","&#0065;","&#-1;","&#99999999999;","&amp","&amp;amp;","&&lt;","&#x41","&#xZZ;","&lt;&gt"};
    for (String h : html) System.out.println("HTML\t" + h + "\t" + call("Zz", h));
    String[] b64 = {"YW\tJj","YW\rJj","YWJj=","YWJ=j","YWI=","YWI","YQ","YQ=","YQ==","Y","YWJj\u0000","=YWJj","YW Jj Z A = =","YWJj\u000bZA=="};
    for (String b : b64) System.out.println("B64\t" + b.replace("\t","\\t").replace("\r","\\r").replace("\u0000","\\0").replace("\u000b","\\v") + "\t" + call("ZQ", b));
    String[] url = {"%","%%41","%4g","%u0041","+%2B+","%C3%A9","%e9%E9"};
    for (String u : url) System.out.println("URL\t" + u + "\t" + call("Zw", u));
    String[] hex = {"4","41 42","4a4A","0x41","ZZ41"};
    for (String h : hex) System.out.println("HEX\t" + h + "\t" + call("Zt", h));
  }
}