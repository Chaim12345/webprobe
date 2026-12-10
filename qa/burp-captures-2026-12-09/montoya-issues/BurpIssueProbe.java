public class BurpIssueProbe {
  public static void main(String[] a) throws Exception {
    Install.run();
    for (String l : AuditIssueCorpus.run()) System.out.println(l);
    System.exit(0);
  }
}
