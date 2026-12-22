import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.persistence.PersistedList;
import burp.api.montoya.persistence.PersistedObject;
import java.util.Comparator;
import java.util.List;

/** M5 golden test (#635): a fixed sequence of extensionData() changes. The
 *  host rebuilds the store from delta frames; the test compares that with the
 *  snapshot it then asks the bridge for. */
public class PersistDeltaExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Persist Delta");
        PersistedObject root = api.persistence().extensionData();
        root.setString("name", "first");
        root.setString("gone", "x");
        root.setBoolean("flag", true);
        root.setByteArray("raw", ByteArray.byteArray(new byte[] { 0, 1, (byte) 0xff }));
        root.setHttpRequest("req", HttpRequest.httpRequestFromUrl("http://127.0.0.1:9/a?b=c"));
        // A child set first, changed after it is attached.
        PersistedObject child = PersistedObject.persistedObject();
        child.setInteger("n", 1);
        root.setChildObject("child", child);
        child.setInteger("n", 2);
        PersistedList<String> names = PersistedList.persistedStringList();
        names.add("a");
        names.add("b");
        child.setStringList("names", names);
        // A grandchild, written through the child.
        PersistedObject inner = PersistedObject.persistedObject();
        child.setChildObject("inner", inner);
        inner.setLong("big", 9_000_000_000L);
        // A child replaced under the same key: the old one is detached and
        // its later writes go nowhere.
        PersistedObject old = PersistedObject.persistedObject();
        root.setChildObject("swapped", old);
        PersistedObject fresh = PersistedObject.persistedObject();
        fresh.setString("v", "new");
        root.setChildObject("swapped", fresh);
        old.setString("v", "stale");
        // Overwrite, delete, and empty a kind.
        root.setString("name", "second");
        root.deleteString("gone");
        root.deleteBoolean("flag");
        root.setChildObject("old", PersistedObject.persistedObject());
        root.deleteChildObject("old");
        // In-place list edits, one persist.list frame each (M5 step 15). The
        // same list under two keys: both change.
        root.setStringList("alias", names);
        names.add("c");
        PersistedList<Integer> ports = PersistedList.persistedIntegerList();
        root.setIntegerList("ports", ports);
        root.setIntegerList("ports", ports);
        ports.add(8080);
        ports.add(443);
        ports.add(0, 80);
        ports.add(22);
        ports.set(1, 8443);
        ports.remove(3);
        ports.remove(Integer.valueOf(443));
        ports.addAll(List.of(1, 2, 3));
        ports.addAll(1, List.of(7));
        ports.removeAll(List.of(2));
        ports.retainAll(List.of(80, 7, 8443, 3));
        ports.sort(Comparator.naturalOrder());
        PersistedList<String> cleared = PersistedList.persistedStringList();
        root.setStringList("cleared", cleared);
        cleared.add("y");
        cleared.clear();
        cleared.add("z");
        PersistedList<ByteArray> blobs = PersistedList.persistedByteArrayList();
        root.setByteArrayList("blobs", blobs);
        blobs.add(ByteArray.byteArray(new byte[] { 1 }));
        blobs.add(ByteArray.byteArray(new byte[] { 2 }));
        blobs.set(0, ByteArray.byteArray(new byte[] { 3, 4 }));
        PersistedList<HttpRequest> requests = PersistedList.persistedHttpRequestList();
        root.setHttpRequestList("requests", requests);
        requests.add(HttpRequest.httpRequestFromUrl("http://127.0.0.1:9/list"));
        // One child object under two keys, then a child that holds its own
        // ancestor: both are written wherever toJson writes them.
        root.setChildObject("twin", inner);
        inner.setString("s", "both");
        inner.setChildObject("back", child);
        child.setInteger("n", 3);
        api.extension().registerUnloadingHandler(() -> names.add("unload"));
        // Preferences: WebProbe writes the file from prefs.* frames (#635).
        var prefs = api.persistence().preferences();
        prefs.setString("theme", "dark");
        prefs.setString("gone", "x");
        prefs.setInteger("n", 1);
        prefs.setInteger("n", 2);
        prefs.deleteString("gone");
        prefs.setBoolean("flag", true);
        api.logging().logToOutput("persist sequence done");
    }
}
