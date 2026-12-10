import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.persistence.PersistedList;
import burp.api.montoya.persistence.PersistedObject;

/** M5 golden test (#635): a fixed sequence of extensionData() changes. The
 *  host rebuilds the store from delta frames; the test compares that with the
 *  bridge's snapshot after unload. */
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
