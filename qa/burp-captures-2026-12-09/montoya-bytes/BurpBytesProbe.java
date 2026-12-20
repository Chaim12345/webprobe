public class BurpBytesProbe {
  public static void main(String[] a) throws Exception {
    Install.run();
    for (String l : ByteArrayCorpus.run()) System.out.println(l);
    System.exit(0);
  }
}
