public class BurpIntruderProbe {
  public static void main(String[] a) throws Exception {
    Install.run();
    for (String l : IntruderCorpus.run()) System.out.println(l);
    System.exit(0);
  }
}
