// The insertion points an extension provides, as WebProbe's own scan asks for
// them, and the markers of an issue's messages (#633), through the public
// Montoya API. A purpose-built test extension, not evidence of BApp parity.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Marker;
import burp.api.montoya.core.Range;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPointType;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;

import java.util.ArrayList;
import java.util.List;

public class InsertionPointsExtension implements BurpExtension {
    /** Writes the payload in hexadecimal, as parameter `at`. */
    static class Hex implements AuditInsertionPoint {
        final HttpRequest base;
        final int at;

        Hex(HttpRequest base, int at) { this.base = base; this.at = at; }

        public String name() { return "item"; }
        public String baseValue() { return "v" + at; }
        public HttpRequest buildHttpRequestWithPayload(ByteArray payload) {
            StringBuilder hex = new StringBuilder();
            for (byte b : payload.getBytes()) hex.append(String.format("%02x", b & 0xff));
            return HttpRequest.httpRequest(base.httpService(), "GET /" + at + "?h=" + hex + " HTTP/1.1\r\nHost: points.test\r\n\r\n");
        }
        public List<Range> issueHighlights(ByteArray payload) { return List.of(); }
        public AuditInsertionPointType type() { return AuditInsertionPointType.EXTENSION_PROVIDED; }
    }

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Insertion points");
        api.scanner().registerInsertionPointProvider(rr -> {
            List<AuditInsertionPoint> points = new ArrayList<>();
            points.add(new Hex(rr.request(), 0));
            // No name: this one alone is left out.
            points.add(new Hex(rr.request(), 1) {
                public String name() { throw new IllegalStateException("no name"); }
            });
            points.add(new Hex(rr.request(), 2));
            points.add(new Hex(rr.request(), 3) {
                public HttpRequest buildHttpRequestWithPayload(ByteArray payload) { throw new IllegalStateException("no request"); }
            });
            return points;
        });

        HttpService service = HttpService.httpService("marked.test", 80, false);
        HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(
                HttpRequest.httpRequest(service, "GET /seen HTTP/1.1\r\nHost: marked.test\r\n\r\n"),
                HttpResponse.httpResponse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
        HttpRequestResponse marked = message.withRequestMarkers(Marker.marker(4, 9))
                .withResponseMarkers(Marker.marker(9, 12), Marker.marker(38, 40));
        api.siteMap().add(AuditIssue.auditIssue("Marked issue", "marked", null, "http://marked.test/seen", AuditIssueSeverity.LOW,
                AuditIssueConfidence.FIRM, null, null, AuditIssueSeverity.LOW, marked));
        for (AuditIssue i : api.siteMap().issues()) {
            for (HttpRequestResponse rr : i.requestResponses())
                api.logging().logToOutput("read back: " + ranges(rr.requestMarkers()) + "| " + ranges(rr.responseMarkers()));
        }
        api.logging().logToOutput("points ready");
    }

    private static String ranges(List<Marker> markers) {
        StringBuilder s = new StringBuilder();
        for (Marker m : markers) s.append(m.range().startIndexInclusive()).append('-').append(m.range().endIndexExclusive()).append(' ');
        return s.toString();
    }
}
