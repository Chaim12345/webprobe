import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import java.lang.reflect.*;
import java.util.ArrayList;
import java.util.List;

/** Runs HttpCorpus against Burp's own Montoya factory (burp.Zsdk) and message
 *  classes, headless and offline. Zsdk's collaborators that only the running
 *  application supplies (scope, project settings, the Guice-built default
 *  header source) are left null; a call that needs one shows up in the golden
 *  file as NullPointerException and is not compared. */
public class BurpRankProbe {
    static Object field(String cls, String name) throws Exception {
        Field f = Class.forName(cls).getDeclaredField(name);
        f.setAccessible(true);
        return f.get(null);
    }

    public static void main(String[] a) throws Exception {
        Object zu = field("burp.Zg_d", "Zu");
        Class<?> zu89 = Class.forName("burp.Zu89"), zfiwC = Class.forName("burp.Zfiw");
        Object zfiw = zfiwC.getConstructor(zu89).newInstance(zu);
        Object ziku = Class.forName("burp.Zcwz").getConstructor(zfiwC).newInstance(zfiw);
        Object zpbk = field("burp.Zpbk", "ZA");
        Constructor<?> c = Class.forName("burp.Zsdk").getConstructor(zfiwC, Class.forName("burp.Ziku"), Class.forName("burp.Zcx8"), zu89, zu89,
                Class.forName("burp.Zf41"), Class.forName("burp.Zgz9"), Class.forName("burp.Zm41"));
        Object f = c.newInstance(zfiw, ziku, null, zu, zu, null, null, null);
        Field zq = f.getClass().getDeclaredField("Zq");
        zq.setAccessible(true);
        zq.set(f, (java.util.function.Supplier<Object>) () -> zpbk);
        ObjectFactoryLocator.FACTORY = (MontoyaObjectFactory) f;
        Security.init();
        List<String> out = new ArrayList<>();
        Runtime.getRuntime().addShutdownHook(new Thread(() -> { System.err.println("SHUTDOWN at " + out.size()); new Throwable().printStackTrace(); }));
        RankCorpus.run((burp.api.montoya.utilities.rank.RankingUtils) Class.forName("burp.Zb1o").getConstructor().newInstance(), l -> { out.add(l); System.out.println(l); System.out.flush(); });
        System.out.println("RUN-END");
    }

    static final class Security { static void init() {} }
}
