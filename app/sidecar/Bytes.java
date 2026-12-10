// Bytes.java: Montoya's ByteArray as Burp 2026.7.1's (burp.Zg_d), checked
// against a 102-call corpus run headless against Burp
// (qa/burp-captures-2026-12-09/montoya-bytes/, #635). A real class rather than
// a proxy, so every overload gets its own null handling; the messages of the
// exceptions Burp's code throws are kept word for word.

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Range;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.regex.Pattern;

final class Bytes implements ByteArray {
    /** Wrapped, not copied: Burp's byteArray(byte...) keeps the caller's array. */
    private final byte[] d;

    Bytes(byte[] d) {
        this.d = d;
    }

    private static NullPointerException npe(String message) {
        return new NullPointerException(message);
    }

    private static final String NO_PATTERN = "Cannot invoke \"java.util.regex.Pattern.matcher(java.lang.CharSequence)\" because \"<parameter1>\" is null";

    static byte[] lowBytes(int[] v) {
        if (v == null) throw npe("Cannot read the array length because \"<parameter0>\" is null");
        byte[] b = new byte[v.length];
        for (int i = 0; i < b.length; i++) b[i] = (byte) v[i];
        return b;
    }

    @Override public byte getByte(int index) { return d[index]; }
    @Override public void setByte(int index, byte value) { d[index] = value; }
    @Override public void setByte(int index, int value) { d[index] = (byte) value; }

    @Override
    public void setBytes(int index, byte... data) {
        if (index < 0 || index >= d.length) throw new IndexOutOfBoundsException();
        if (data == null) throw npe("Cannot read the array length because \"<parameter2>\" is null");
        if (index + data.length > d.length) throw new IllegalArgumentException("Data to set causes overflow.");
        System.arraycopy(data, 0, d, index, data.length);
    }

    @Override public void setBytes(int index, int... data) { setBytes(index, lowBytes(data)); }

    @Override
    public void setBytes(int index, ByteArray data) {
        if (data == null) throw npe("Cannot invoke \"burp.api.montoya.core.ByteArray.getBytes()\" because \"<parameter2>\" is null");
        setBytes(index, data.getBytes());
    }

    @Override public int length() { return d.length; }
    @Override public byte[] getBytes() { return d.clone(); }

    @Override
    public ByteArray subArray(int start, int end) {
        if (start > end) throw new IllegalArgumentException("Start index is greater than end index.");
        if (start < 0 || end > d.length) throw new IndexOutOfBoundsException();
        return new Bytes(Arrays.copyOfRange(d, start, end));
    }

    @Override
    public ByteArray subArray(Range range) {
        if (range == null) throw npe("Cannot invoke \"burp.api.montoya.core.Range.startIndexInclusive()\" because \"<parameter1>\" is null");
        return subArray(range.startIndexInclusive(), range.endIndexExclusive());
    }

    @Override public ByteArray copy() { return new Bytes(d.clone()); }
    @Override public ByteArray copyToTempFile() { return new Bytes(d.clone()); }

    @Override public int indexOf(ByteArray s) { return Messages.indexOf(d, new Object[] { s }); }
    @Override public int indexOf(String s) { return Messages.indexOf(d, new Object[] { s }); }
    @Override public int indexOf(ByteArray s, boolean cs) { return Messages.indexOf(d, new Object[] { s, cs }); }
    @Override public int indexOf(String s, boolean cs) { return Messages.indexOf(d, new Object[] { s, cs }); }
    @Override public int indexOf(ByteArray s, boolean cs, int from, int to) { return Messages.indexOf(d, new Object[] { s, cs, from, to }); }
    @Override public int indexOf(String s, boolean cs, int from, int to) { return Messages.indexOf(d, new Object[] { s, cs, from, to }); }

    @Override
    public int indexOf(Pattern p) {
        if (p == null) throw npe(NO_PATTERN);
        return Messages.indexOf(d, new Object[] { p });
    }

    @Override
    public int indexOf(Pattern p, int from, int to) {
        if (p == null) throw npe(NO_PATTERN);
        return Messages.indexOf(d, new Object[] { p, from, to });
    }

    @Override public int countMatches(ByteArray s) { return Messages.countMatches(d, new Object[] { s }); }
    @Override public int countMatches(String s) { return Messages.countMatches(d, new Object[] { s }); }
    @Override public int countMatches(ByteArray s, boolean cs) { return Messages.countMatches(d, new Object[] { s, cs }); }
    @Override public int countMatches(String s, boolean cs) { return Messages.countMatches(d, new Object[] { s, cs }); }
    @Override public int countMatches(ByteArray s, boolean cs, int from, int to) { return Messages.countMatches(d, new Object[] { s, cs, from, to }); }
    @Override public int countMatches(String s, boolean cs, int from, int to) { return Messages.countMatches(d, new Object[] { s, cs, from, to }); }

    @Override
    public int countMatches(Pattern p) {
        if (p == null) throw npe(NO_PATTERN);
        return Messages.countMatches(d, new Object[] { p });
    }

    @Override
    public int countMatches(Pattern p, int from, int to) {
        if (p == null) throw npe(NO_PATTERN);
        return Messages.countMatches(d, new Object[] { p, from, to });
    }

    @Override
    public ByteArray withAppended(byte... more) {
        if (more == null) throw npe("Cannot read the array length because \"<parameter1>\" is null");
        byte[] out = Arrays.copyOf(d, d.length + more.length);
        System.arraycopy(more, 0, out, d.length, more.length);
        return new Bytes(out);
    }

    @Override public ByteArray withAppended(int... more) { return withAppended(lowBytes(more)); }

    @Override
    public ByteArray withAppended(String text) {
        if (text == null) throw new IllegalArgumentException("Text to append cannot be null.");
        return withAppended(Messages.lowBytes(text));
    }

    @Override
    public ByteArray withAppended(ByteArray other) {
        if (other == null) throw new IllegalArgumentException("ByteArray to append cannot be null.");
        return withAppended(other.getBytes());
    }

    @Override public String toString() { return new String(d, StandardCharsets.ISO_8859_1); }

    @Override
    public Iterator<Byte> iterator() {
        List<Byte> l = new ArrayList<>(d.length);
        for (byte b : d) l.add(b);
        return l.iterator();
    }

    @Override public final int hashCode() { return Arrays.hashCode(d); }

    @Override
    public final boolean equals(Object o) {
        return o instanceof ByteArray b && Arrays.equals(d, b.getBytes());
    }
}
