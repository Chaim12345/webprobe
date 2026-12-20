import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
public class EncProbe {
  static String show(byte[] b) { return new String(b, StandardCharsets.ISO_8859_1); }
  public static void main(String[] a) throws Exception {
    Class<?> panel = Class.forName("burp.Zgze");
    Field f = panel.getDeclaredField("ZG"); f.setAccessible(true);
    String[] labels = (String[]) f.get(null);
    Class<?> enc = Class.forName("net.portswigger.Zsh");
    String[] names = {"ZD","Zd","ZX","Zj","ZN","Z_","ZE","ZI","Zk","ZK","Zq","ZG","ZM"};
    byte[] all = new byte[256]; for (int i = 0; i < 256; i++) all[i] = (byte) i;
    String[] vectors = {"abc", "a<&\u00e9", "A z9'\"", ""};
    for (int i = 0; i < names.length; i++) {
      Method m = enc.getDeclaredMethod(names[i], byte[].class); m.setAccessible(true);
      System.out.println("### " + i + "\t" + (i < labels.length ? labels[i] : "?") + "\t" + names[i]);
      for (String v : vectors) System.out.println("V\t" + v + "\t" + show((byte[]) m.invoke(null, (Object) v.getBytes(StandardCharsets.ISO_8859_1))));
      StringBuilder sb = new StringBuilder();
      for (int c = 0; c < 256; c++) { byte[] out = (byte[]) m.invoke(null, (Object) new byte[]{(byte) c}); String s = show(out); if (!(s.length() == 1 && s.charAt(0) == (char) c)) sb.append(c).append('=').append(s.replace("\n","\\n")).append(' '); }
      System.out.println("B\t" + sb);
    }
  }
}
