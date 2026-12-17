# A Python (Jython) legacy extension (R-13): a proxy listener that tags
# requests with a header from a helper module in the modules folder, and
# drops GET /drop. Loaded by ext_host's python_extension_* tests.
from burp import IBurpExtender, IProxyListener, IInterceptedProxyMessage
import wp_helper


class BurpExtender(IBurpExtender, IProxyListener):
    def registerExtenderCallbacks(self, callbacks):
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("Python proxy listener")
        callbacks.registerProxyListener(self)
        callbacks.printOutput("python listener registered")

    def processProxyMessage(self, isRequest, message):
        if not isRequest:
            return
        info = message.getMessageInfo()
        raw = self._helpers.bytesToString(info.getRequest())
        if raw.startswith("GET /drop"):
            message.setInterceptAction(IInterceptedProxyMessage.ACTION_DROP)
            return
        end = raw.index("\r\n")
        edited = raw[:end] + "\r\n" + wp_helper.header() + raw[end:]
        info.setRequest(self._helpers.stringToBytes(edited))
