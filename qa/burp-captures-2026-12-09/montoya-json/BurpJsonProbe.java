public class BurpJsonProbe {
  public static void main(String[] a) throws Exception {
    Install.run();
    for (String l : JsonCorpus.run()) System.out.println(l);
    System.exit(0);
  }
}
