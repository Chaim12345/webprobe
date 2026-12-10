import java.time.*; import java.time.format.*; import java.util.*;
public class DatePat {
  public static void main(String[] a) {
    String[] pats = {"M/d/yy","MMM d, y","MMMM d, y","E d/M/y","MM/yy","MM/yyyy","E dd.MM.yyyy","yyyy-MM-dd","EEEE, MMMM d, uuuu","D DD DDD","Q QQ QQQ QQQQ","h:mm a","HH:mm:ss","K k","''","'at' H 'o''clock'","G GGGG GGGGG","y yy yyy yyyy yyyyy","M MM MMM MMMM MMMMM","L LLL LLLL","E EE EEE EEEE EEEEE","e ee eee eeee","c ccc cccc","w ww","W","F","a","S SS SSS","n","A","[yyyy]","dd.MM.yy HH:mm","{","#","b","yyyy-MM-dd'T'HH:mm","Y YYYY"};
    LocalDateTime[] ds = {LocalDateTime.of(2026,1,5,0,0,0), LocalDateTime.of(1999,12,31,12,0,0), LocalDateTime.of(2024,2,29,0,0,0), LocalDateTime.of(2026,12,27,0,0,0)};
    for (String p : pats) {
      StringBuilder sb = new StringBuilder(p).append("\t");
      try {
        DateTimeFormatter f = DateTimeFormatter.ofPattern(p);
        for (LocalDateTime d : ds) { try { sb.append(f.format(d)); } catch (Exception e) { sb.append("ERR:" + e.getClass().getSimpleName()); } sb.append("\t"); }
      } catch (Exception e) { sb.append("INVALID"); }
      System.out.println(sb);
    }
    LocalDate x = LocalDate.of(2024,1,31);
    System.out.println("plusMonths " + x.plusMonths(1) + " " + x.plusMonths(1).plusMonths(1) + " leap+1y " + LocalDate.of(2024,2,29).plusYears(1));
  }
}
