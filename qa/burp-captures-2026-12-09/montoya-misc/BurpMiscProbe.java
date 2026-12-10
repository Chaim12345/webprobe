public class BurpMiscProbe {
  public static void main(String[] a) throws Exception {
    Install.run();
    for (String l : MiscCorpus.run()) System.out.println(l);
    System.exit(0);
  }
}
