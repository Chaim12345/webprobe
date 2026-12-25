# A Python (Jython) legacy extension (#2156): an HTTP listener that changes a
# header of every request and response. Loaded by ext_host's test
# python_extension_http_listener_changes_headers.
from burp import IBurpExtender, IHttpListener


class BurpExtender(IBurpExtender, IHttpListener):
    def registerExtenderCallbacks(self, callbacks):
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("Python HTTP listener")
        callbacks.registerHttpListener(self)
        callbacks.printOutput("http listener registered")

    def processHttpMessage(self, toolFlag, isRequest, info):
        raw = info.getRequest() if isRequest else info.getResponse()
        analyzed = (self._helpers.analyzeRequest(info) if isRequest
                    else self._helpers.analyzeResponse(raw))
        headers = [h for h in analyzed.getHeaders() if not h.startswith("X-Tag:")]
        headers.append("X-Tag: listener")
        built = self._helpers.buildHttpMessage(headers, raw[analyzed.getBodyOffset():])
        if isRequest:
            info.setRequest(built)
        else:
            info.setResponse(built)
            info.setComment("seen, was '%s'" % info.getComment())
