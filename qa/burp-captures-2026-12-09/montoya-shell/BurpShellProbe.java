public class BurpShellProbe {
  public static void main(String[] a) throws Exception {
    Install.run();
    burp.api.montoya.utilities.shell.ShellUtils su = (burp.api.montoya.utilities.shell.ShellUtils) Class.forName("burp.Zibs").getConstructor().newInstance();
    for (String l : ShellCorpus.run(su)) System.out.println(l);
    System.exit(0);
  }
}
