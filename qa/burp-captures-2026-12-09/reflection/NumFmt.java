import java.text.*; import java.math.*;
public class NumFmt {
  static String f(String v, int minI, int maxI, int minF, int maxF) {
    NumberFormat nf = NumberFormat.getInstance(java.util.Locale.US);
    nf.setGroupingUsed(false);
    nf.setMaximumFractionDigits(maxF); nf.setMaximumIntegerDigits(maxI);
    nf.setMinimumFractionDigits(minF); nf.setMinimumIntegerDigits(minI);
    return nf.format(new BigDecimal(v));
  }
  public static void main(String[] a) {
    String[] vals = {"0","5","-5","12345","0.5","1.5","2.5","-0.4","-0.5","0.125","3.14159","100","-100.75","0.0001"};
    int[][] cfgs = {{0,0,0,0},{0,127,0,0},{0,127,0,127},{1,127,0,2},{3,127,2,2},{0,2,0,3},{4,3,1,1},{0,1,0,0},{2,2,0,0}};
    for (int[] c : cfgs) for (String v : vals)
      System.out.println(c[0]+","+c[1]+","+c[2]+","+c[3]+"\t"+v+"\t"+f(v,c[0],c[1],c[2],c[3]));
  }
}
