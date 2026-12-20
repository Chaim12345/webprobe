public class BurpCoreProbe {
  public static void main(String[] a) throws Exception {
    Install.run();
    for (String l : CoreValuesCorpus.run()) System.out.println(l);
    System.exit(0);
  }
}
