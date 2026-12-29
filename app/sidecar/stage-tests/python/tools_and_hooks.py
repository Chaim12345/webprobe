# A Python (Jython) legacy extension (#633): the calls into WebProbe's tools
# and the hooks beside the listeners, with the values a script hands over: its
# own lists and arrays of offsets, strings for bytes, None. Loaded by
# ext_host's python_extension_reaches_tools_and_hooks.
from array import array

from burp import (IBurpExtender, IMessageEditorTab, IMessageEditorTabFactory,
                  IScannerInsertionPoint, IScannerInsertionPointProvider)
from javax.swing import JLabel


class Tab(IMessageEditorTab):
    def __init__(self, controller):
        self._controller = controller
        self._message = None

    def getTabCaption(self):
        return "Python tab"

    def getUiComponent(self):
        return JLabel("python")

    def isEnabled(self, content, isRequest):
        return isRequest and len(content) > 0

    def setMessage(self, content, isRequest):
        self._message = content

    def getMessage(self):
        return self._message

    def isModified(self):
        return False

    def getSelectedData(self):
        return None


class Point(IScannerInsertionPoint):
    def getInsertionPointName(self):
        return "python"

    def getBaseValue(self):
        return "base"

    def buildRequest(self, payload):
        return "GET /py/" + payload.tostring() + " HTTP/1.1\r\n\r\n"

    def getPayloadOffsets(self, payload):
        return [8, 8 + len(payload)]

    def getInsertionPointType(self):
        return IScannerInsertionPoint.INS_EXTENSION_PROVIDED


class BurpExtender(IBurpExtender, IMessageEditorTabFactory,
                   IScannerInsertionPointProvider):
    def registerExtenderCallbacks(self, callbacks):
        callbacks.setExtensionName("Python tools")
        request = "GET /send?a=1 HTTP/1.1\r\nHost: py.test\r\n\r\n"
        callbacks.sendToRepeater("py.test", 8443, True, request, "Python tab")
        callbacks.sendToIntruder("py.test", 80, False, request, [[12, 13]])
        seen = callbacks.getProxyHistory()[0]
        marked = callbacks.applyMarkers(
            seen, [array("i", [4, 9])], [[0, 4], (5, 8), None])
        callbacks.printOutput("markers: %s %s" % (
            [list(p) for p in marked.getRequestMarkers()],
            [list(p) for p in marked.getResponseMarkers()]))
        callbacks.registerMessageEditorTabFactory(self)
        callbacks.registerScannerInsertionPointProvider(self)
        callbacks.printOutput("hooks: %d %d" % (
            len(callbacks.getMessageEditorTabFactories()),
            len(callbacks.getScannerInsertionPointProviders())))

    def createNewInstance(self, controller, editable):
        return Tab(controller)

    def getInsertionPoints(self, base):
        return [Point()]
