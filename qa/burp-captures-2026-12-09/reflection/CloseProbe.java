import java.lang.reflect.*;
public class CloseProbe {
  public static void main(String[] a) throws Exception {
    for (String n : new String[]{"burp.Zfwi", "burp.Zhj2"}) {
      Class<?> c = Class.forName(n);
      Field d = c.getField("DEFAULT_BEHAVIOUR");
      StringBuilder sb = new StringBuilder(n + " default=" + d.get(null) + " codes:");
      Method code = null;
      for (Method m : c.getDeclaredMethods()) if (m.getParameterCount() == 0 && m.getReturnType() == String.class && !Modifier.isStatic(m.getModifiers()) && !m.getName().equals("toString") && !m.getName().equals("name")) code = m;
      for (Object e : c.getEnumConstants()) sb.append(" ").append(e).append("=").append(code == null ? "?" : code.invoke(e));
      System.out.println(sb);
    }
  }
}
