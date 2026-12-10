import burp.api.montoya.core.ByteArray;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.utilities.*;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;

/** Runs UtilsCorpus against Burp's own utility classes (headless, offline).
 *  Only ByteArray creation is supplied here (a plain byte[] holder); every
 *  utility result comes from Burp's code. */
public class BurpUtilsProbe {
    static ByteArray bytes(byte[] b) {
        byte[] v = b.clone();
        return (ByteArray) Proxy.newProxyInstance(BurpUtilsProbe.class.getClassLoader(), new Class<?>[] { ByteArray.class }, (p, m, a) -> switch (m.getName()) {
            case "getBytes" -> v.clone();
            case "length" -> v.length;
            case "getByte" -> v[(Integer) a[0]];
            case "copy" -> bytes(v);
            case "toString" -> new String(v, java.nio.charset.StandardCharsets.ISO_8859_1);
            case "hashCode" -> java.util.Arrays.hashCode(v);
            case "equals" -> a[0] instanceof ByteArray o && java.util.Arrays.equals(v, o.getBytes());
            case "subArray" -> bytes(java.util.Arrays.copyOfRange(v, (Integer) a[0], a.length > 1 ? (Integer) a[1] : v.length));
            case "iterator" -> { List<Byte> l = new ArrayList<>(); for (byte x : v) l.add(x); yield l.iterator(); }
            default -> throw new UnsupportedOperationException("probe ByteArray." + m.getName());
        });
    }

    public static void main(String[] args) throws Exception {
        java.lang.reflect.Method zf = Class.forName("burp.Zg_d").getDeclaredMethod("ZF", byte[].class);
        zf.setAccessible(true);
        java.util.function.Function<byte[], ByteArray> real = b -> { try { return (ByteArray) zf.invoke(null, (Object) b); } catch (Exception e) { throw new RuntimeException(e); } };
        MontoyaObjectFactory f = (MontoyaObjectFactory) Proxy.newProxyInstance(BurpUtilsProbe.class.getClassLoader(), new Class<?>[] { MontoyaObjectFactory.class }, (p, m, a) -> switch (m.getName()) {
            case "byteArray" -> a[0] instanceof byte[] b ? real.apply(b) : a[0] instanceof String s ? real.apply(s.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1)) : real.apply(intsToBytes((int[]) a[0]));
            case "byteArrayOfLength" -> real.apply(new byte[(Integer) a[0]]);
            default -> throw new UnsupportedOperationException("probe factory." + m.getName());
        });
        ObjectFactoryLocator.FACTORY = f;
        // Burp registers BouncyCastle at startup; the digests other than the JDK's need it.
        for (String p : new String[] { "org.bouncycastle.jce.provider.BouncyCastleProvider" }) {
            try { java.security.Security.addProvider((java.security.Provider) Class.forName(p).getConstructor().newInstance()); System.err.println("provider " + p); }
            catch (Throwable t) { System.err.println("no provider " + p + " " + t); }
        }
        HtmlUtils html = (HtmlUtils) Class.forName("burp.Zgjf").getConstructor().newInstance();
        Base64Utils b64 = (Base64Utils) Class.forName("burp.Zb3m").getConstructor(MontoyaObjectFactory.class).newInstance(f);
        CompressionUtils comp = (CompressionUtils) Class.forName("burp.Zic").getConstructor(MontoyaObjectFactory.class).newInstance(f);
        CryptoUtils crypto = (CryptoUtils) Class.forName("burp.Zwxu").getConstructor(MontoyaObjectFactory.class).newInstance(f);
        StringUtils str = (StringUtils) Class.forName("burp.Zwgy").getConstructor().newInstance();
        NumberUtils num = (NumberUtils) Class.forName("burp.Zp9t").getConstructor().newInstance();
        ByteUtils by = (ByteUtils) Class.forName("burp.Zg0z").getConstructor(MontoyaObjectFactory.class).newInstance(f);
        List<String> out = new ArrayList<>();
        UtilsCorpus.run(html, b64, comp, crypto, str, num, by, out::add);
        for (String l : out) System.out.println(l);
        try { comp.compress(bytes(new byte[] { 1 }), CompressionType.BROTLI); } catch (Throwable t) { System.err.println("brotli: " + t); t.printStackTrace(); }
        try { crypto.generateDigest(bytes(new byte[] { 1 }), DigestAlgorithm.BLAKE2B_160); } catch (Throwable t) { System.err.println("blake: " + t); }
    }

    static byte[] intsToBytes(int[] i) { byte[] b = new byte[i.length]; for (int k = 0; k < i.length; k++) b[k] = (byte) i[k]; return b; }
}
