import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
public class Ent {
  static String show(byte[] b) { StringBuilder s = new StringBuilder(); for (byte x : b) { int c = x & 0xff; if (c < 0x20 || c >= 0x7f) s.append(String.format("\\x%02x", c)); else s.append((char) c); } return s.toString(); }
  static String call(String m, String in) throws Exception { Method x = Class.forName("net.portswigger.Zsh").getDeclaredMethod(m, byte[].class); x.setAccessible(true); try { return show((byte[]) x.invoke(null, (Object) in.getBytes(StandardCharsets.ISO_8859_1))); } catch (InvocationTargetException e) { return "EXC " + e.getCause().getMessage(); } }
  public static void main(String[] a) throws Exception {
    for (String n : a[0].split(" ")) System.out.println("ENT\t" + n + "\t" + call("Zz", "&" + n + ";"));
    for (String n : a[1].split(" ")) System.out.println("HX\t" + n + "\t" + call("Zz", n));
    for (String n : a[2].split(" ")) System.out.println("URL\t" + n + "\t" + call("Zw", n));
  }
}