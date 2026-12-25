import burp.api.montoya.*;
import burp.api.montoya.proxy.*;
import burp.api.montoya.proxy.http.*;
import burp.api.montoya.proxy.websocket.*;
import java.nio.file.*;
import java.util.*;
public class Sit implements BurpExtension {
  static String b(burp.api.montoya.core.ByteArray a){ return a==null?"null":"\""+Base64.getEncoder().encodeToString(a.getBytes())+"\""; }
  public void initialize(MontoyaApi api){
    api.extension().setName("proxy sitting");
    Path io=Path.of(System.getProperty("sit.io"));
    api.proxy().registerRequestHandler(new ProxyRequestHandler(){
      public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest q){ return q.path().contains("holdreq")?ProxyRequestReceivedAction.intercept(q):ProxyRequestReceivedAction.continueWith(q); }
      public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest q){ return ProxyRequestToBeSentAction.continueWith(q); }});
    api.proxy().registerWebSocketCreationHandler(c -> c.proxyWebSocket().registerProxyMessageHandler(new ProxyMessageHandler(){
      public TextMessageReceivedAction handleTextMessageReceived(InterceptedTextMessage m){ return m.payload().contains("HOLD")?TextMessageReceivedAction.intercept(m):TextMessageReceivedAction.continueWith(m); }
      public TextMessageToBeSentAction handleTextMessageToBeSent(InterceptedTextMessage m){ return TextMessageToBeSentAction.continueWith(m); }
      public BinaryMessageReceivedAction handleBinaryMessageReceived(InterceptedBinaryMessage m){ return BinaryMessageReceivedAction.continueWith(m); }
      public BinaryMessageToBeSentAction handleBinaryMessageToBeSent(InterceptedBinaryMessage m){ return BinaryMessageToBeSentAction.continueWith(m); }}));
    Thread t=new Thread(()->{ for(int n=1;;){ try{
        Path c=io.resolve(n+".cmd"); if(!Files.exists(c)){ Thread.sleep(200); continue; }
        String[] a=Files.readString(c).strip().split(" ",2); String out="ok";
        try{ switch(a[0]){
          case "import" -> api.burpSuite().importProjectOptionsFromJson(Files.readString(Path.of(a[1])));
          case "export" -> Files.writeString(Path.of(a[1]), api.burpSuite().exportProjectOptionsAsJson());
          case "interceptoff" -> api.proxy().disableIntercept();
          case "dump" -> { StringBuilder s=new StringBuilder("["); for(ProxyHttpRequestResponse h: api.proxy().history()){ if(s.length()>1)s.append(",\n");
             s.append("{\"path\":\"").append(h.finalRequest().path().replace("\"","")).append("\",\"final\":").append(b(h.finalRequest().toByteArray())).append(",\"request\":").append(b(h.request().toByteArray()))
              .append(",\"edited\":").append(h.edited()).append(",\"status\":").append(h.response()==null?"null":""+h.response().statusCode())
              .append(",\"response\":").append(h.response()==null?"null":b(h.response().toByteArray())).append(",\"original\":").append(h.originalResponse()==null?"null":b(h.originalResponse().toByteArray())).append("}"); }
             Files.writeString(Path.of(a[1]), s.append("]").toString()); }
          default -> out="unknown"; } }catch(Throwable e){ out="failed "+e; }
        Files.writeString(io.resolve(n+".tmp"),out); Files.move(io.resolve(n+".tmp"),io.resolve(n+".done")); n++;
      }catch(Throwable e){ api.logging().logToError(e.toString()); return; } } });
    t.setDaemon(true); t.start();
  }
}
