import java.lang.reflect.*;
public class SubProbe {
  public static void main(String[] a) throws Exception {
    Class<?> hs = Class.forName("net.portswigger.Zhs");
    Method zq = hs.getMethod("Zq", String.class);
    byte[] b = (byte[]) zq.invoke(null, "\u65e5\u672c\u8a9e");
    StringBuilder sb = new StringBuilder();
    for (byte x : b) sb.append(String.format("%02x ", x));
    System.out.println("Zhs.Zq(\"\u65e5\u672c\u8a9e\") = " + sb);
    Class<?> ru = Class.forName("net.portswigger.Zru");
    Method zr = ru.getMethod("ZR", byte[].class, int.class, int.class);
    byte[] s = (byte[]) zr.invoke(null, b, 1, 2);
    System.out.println("substring(1,1) = " + String.format("%02x", s[0]) + " '" + (char)(s[0] & 0xff) + "'");
  }
}
