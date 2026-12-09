import java.lang.reflect.*; import java.time.*; import java.time.format.*;
public class DateProbe {
  public static void main(String[] a) throws Exception {
    Class<?> c = Class.forName("burp.Ze78");
    Method m = c.getMethod("ZW", int.class);
    ZonedDateTime[] ds = { ZonedDateTime.of(2026,1,5,7,8,9,0,ZoneId.systemDefault()), ZonedDateTime.of(1999,12,31,23,59,0,0,ZoneId.systemDefault()) };
    for (int i = 0; i < 6; i++) {
      DateTimeFormatter f = (DateTimeFormatter) m.invoke(null, i);
      StringBuilder sb = new StringBuilder();
      for (ZonedDateTime d : ds) sb.append(f.format(d)).append(" | ");
      System.out.println(i + "\t" + sb + "\t" + f);
    }
    System.out.println("zone=" + ZoneId.systemDefault() + " locale=" + java.util.Locale.getDefault());
  }
}
