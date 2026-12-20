public class BurpActionsProbe {
  public static void main(String[] a) throws Exception {
    Install.run();
    for (String l : ActionsCorpus.run()) System.out.println(l);
    System.exit(0);
  }
}
