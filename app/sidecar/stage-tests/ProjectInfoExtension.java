// M4 row 5 (#612): project().name() and id() come from WebProbe's open
// project. The test sets the project path before the extension runs, so the
// name is the file name with its extension, as Burp reports it, and the id is a UUID that does
// not change between calls.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class ProjectInfoExtension implements BurpExtension {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    @Override
    public void initialize(MontoyaApi api) {
        var project = api.project();
        check("acme-audit.json".equals(project.name()), "name is the project file's name: " + project.name());
        String id = project.id();
        check(id.matches("[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"), "id is a UUID: " + id);
        check(id.equals(project.id()), "id is stable across calls");
        api.logging().logToError("project info regression passed: " + id);
    }
}
