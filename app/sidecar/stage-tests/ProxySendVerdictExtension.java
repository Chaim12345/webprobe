// #865: frames an extension sends on a proxied WebSocket
// (ProxyWebSocket.sendTextMessage) pass the Proxy WebSocket handlers like the
// peer's own: this extension's handler drops one and rewrites another.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.proxy.websocket.BinaryMessageReceivedAction;
import burp.api.montoya.proxy.websocket.BinaryMessageToBeSentAction;
import burp.api.montoya.proxy.websocket.InterceptedBinaryMessage;
import burp.api.montoya.proxy.websocket.InterceptedTextMessage;
import burp.api.montoya.proxy.websocket.ProxyMessageHandler;
import burp.api.montoya.proxy.websocket.ProxyWebSocket;
import burp.api.montoya.proxy.websocket.TextMessageReceivedAction;
import burp.api.montoya.proxy.websocket.TextMessageToBeSentAction;
import burp.api.montoya.websocket.Direction;

public class ProxySendVerdictExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("proxy send verdict");
        api.proxy().registerWebSocketCreationHandler(creation -> {
            ProxyWebSocket socket = creation.proxyWebSocket();
            socket.registerProxyMessageHandler(new ProxyMessageHandler() {
                @Override
                public TextMessageReceivedAction handleTextMessageReceived(InterceptedTextMessage m) {
                    if (m.direction() == Direction.CLIENT_TO_SERVER && m.payload().equals("drop-me"))
                        return TextMessageReceivedAction.drop();
                    if (m.direction() == Direction.CLIENT_TO_SERVER && m.payload().equals("rewrite-me"))
                        return TextMessageReceivedAction.continueWith("rewritten");
                    return TextMessageReceivedAction.continueWith(m);
                }

                @Override
                public TextMessageToBeSentAction handleTextMessageToBeSent(InterceptedTextMessage m) {
                    return TextMessageToBeSentAction.continueWith(m);
                }

                @Override
                public BinaryMessageReceivedAction handleBinaryMessageReceived(InterceptedBinaryMessage m) {
                    return BinaryMessageReceivedAction.continueWith(m);
                }

                @Override
                public BinaryMessageToBeSentAction handleBinaryMessageToBeSent(InterceptedBinaryMessage m) {
                    return BinaryMessageToBeSentAction.continueWith(m);
                }
            });
            // Sent from a thread: the creation handler returns first, and the
            // relay may not list the socket until it has.
            Thread t = new Thread(() -> {
                for (String text : new String[] { "drop-me", "rewrite-me", "done" }) {
                    for (int attempt = 0; ; attempt++) {
                        try {
                            socket.sendTextMessage(text, Direction.CLIENT_TO_SERVER);
                            break;
                        } catch (RuntimeException notLiveYet) {
                            if (attempt == 50) {
                                api.logging().logToError("proxy send failed: " + notLiveYet);
                                return;
                            }
                            try { Thread.sleep(100); } catch (InterruptedException e) { return; }
                        }
                    }
                }
                api.logging().logToError("proxy send verdict sent");
            }, "proxy-send");
            t.setDaemon(true);
            t.start();
        });
    }
}
