import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.http.message.responses.analysis.Attribute;
import burp.api.montoya.http.message.responses.analysis.AttributeType;
import burp.api.montoya.http.message.responses.analysis.ResponseVariationsAnalyzer;

/** M5 (#635): HttpResponse.attributes and the variations analyzer answer
 *  from WebProbe's port of Burp's attribute engine. The test compares the
 *  logged values with the engine's own on the same bytes. */
public class AttributesExtension implements BurpExtension {
    static final String A = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 63\r\n\r\n<html><head><title>One</title></head><body><h1>a b c</h1></body></html>";
    static final String B = "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 58\r\n\r\n<html><head><title>Two</title></head><body><p>d</p></body></html>";

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Attributes");
        HttpResponse a = HttpResponse.httpResponse(A);
        for (Attribute at : a.attributes(AttributeType.STATUS_CODE, AttributeType.PAGE_TITLE, AttributeType.WORD_COUNT, AttributeType.TAG_NAMES))
            api.logging().logToOutput("attr " + at.type().name() + "=" + at.value());
        ResponseVariationsAnalyzer v = api.http().createResponseVariationsAnalyzer();
        api.logging().logToOutput("before invariant=" + v.invariantAttributes().size() + " variant=" + v.variantAttributes().size());
        v.updateWith(a);
        v.updateWith(HttpResponse.httpResponse(A));
        api.logging().logToOutput("same variant=" + v.variantAttributes().size());
        v.updateWith(HttpResponse.httpResponse(B));
        api.logging().logToOutput("status variant=" + v.variantAttributes().contains(AttributeType.STATUS_CODE)
                + " title variant=" + v.variantAttributes().contains(AttributeType.PAGE_TITLE)
                + " total=" + (v.variantAttributes().size() + v.invariantAttributes().size()));
        api.logging().logToOutput("attributes done");
    }
}
