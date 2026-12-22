/** The Rust library the host offers for pure functions, called in process
 *  through JNI (ADR 0004, "two transports"). When it is absent or does not
 *  match, {@link #LOADED} is false and each caller runs its Java copy. */
final class Native {
    /** The ABI_VERSION of app/montoya_native this class was written for. */
    private static final int ABI_VERSION = 1;

    static final boolean LOADED;

    static {
        boolean ok = false;
        try {
            String path = System.getProperty("webprobe.native");
            if (path != null) {
                System.load(path);
                ok = abiVersion() == ABI_VERSION;
            }
        } catch (Throwable t) {
            ok = false;
        }
        LOADED = ok;
    }

    private Native() {}

    static native int abiVersion();

    /** MimeSniff.sniff(message, offset), or -1 when it cannot answer. */
    static native int sniff(byte[] message, int offset);
}
