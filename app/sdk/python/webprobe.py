"""Client for the WebProbe REST API. Standard library only (Python 3.8+).

Start an instance with no window, then drive it:

    WEBPROBE_API_KEY=... webprobe-headless api --port 8090 --key-env WEBPROBE_API_KEY --proxy-port 8080

    from webprobe import WebProbe
    wp = WebProbe("http://127.0.0.1:8090", key=os.environ["WEBPROBE_API_KEY"])
    wp.scope_add(pattern="http://target.example/")
    task = wp.scan_start(urls=["http://target.example/"])
    wp.wait_for_task(task["task_id"])
    for issue in wp.issues_list()["issues"]:
        print(issue["severity"], issue["name"], issue["host"] + issue["path"])
    wp.report_write(path="report.html")

Every tool of the catalog is a method: `wp.tools()` lists them with their
JSON Schema parameters, and `wp.<tool>(**arguments)` calls one and returns
its decoded result. `wp.call(tool, arguments, origins=[...])` is the same
call with the origins that bound what the sending tools may reach.
"""

import json
import time
import urllib.error
import urllib.request

__all__ = ["WebProbe", "WebProbeError"]


class WebProbeError(Exception):
    """A tool reported an error, or the API refused or could not be reached."""


class WebProbe:
    def __init__(self, base="http://127.0.0.1:8080", key="", timeout=120.0, origins=None):
        self.base = base.rstrip("/")
        self.key = key
        self.timeout = timeout
        # Origins sent with every call unless the call names its own.
        self.origins = list(origins or [])
        self._names = None

    # -- transport ---------------------------------------------------

    def _url(self, path):
        prefix = "/" + self.key if self.key else ""
        return self.base + prefix + path

    def _request(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(
            self._url(path),
            data=data,
            method=method,
            headers={"Content-Type": "application/json"},
        )
        # A local API is never reached through a system proxy.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=self.timeout) as response:
                text = response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")
            raise WebProbeError("HTTP %d: %s" % (e.code, detail)) from None
        except urllib.error.URLError as e:
            raise WebProbeError("cannot reach %s: %s" % (self.base, e.reason)) from None
        return json.loads(text) if text else None

    # -- endpoints ---------------------------------------------------

    def tools(self):
        """The tool catalog: name, description and parameters of each tool."""
        return self._request("GET", "/v0.1/tools")["tools"]

    def openapi(self):
        """The API's OpenAPI 3 document."""
        return self._request("GET", "/v0.1/openapi.json")

    def dashboard(self):
        """The dashboard snapshot: tasks, issue counts and the event log."""
        return self._request("GET", "/v0.1/dashboard/data")

    def issue_definitions(self):
        return self._request("GET", "/v0.1/knowledge_base/issue_definitions")

    def call_raw(self, tool, arguments=None, origins=None):
        """Call a tool and return the API's envelope unchanged:
        {"ok", "tool", "content", "sends", "history"}."""
        body = {"tool": tool, "args": arguments or {}}
        chosen = self.origins if origins is None else list(origins)
        if chosen:
            body["origins"] = chosen
        return self._request("POST", "/v0.1/tools/call", body)

    def call(self, tool, arguments=None, origins=None):
        """Call a tool. Returns its result, decoded when it is JSON; raises
        WebProbeError when the tool reports an error."""
        envelope = self.call_raw(tool, arguments, origins)
        content = envelope.get("content", "")
        if not envelope.get("ok"):
            raise WebProbeError("%s: %s" % (tool, content))
        try:
            return json.loads(content)
        except (TypeError, ValueError):
            return content

    def __getattr__(self, name):
        # Only called for names that are not real attributes: every catalog
        # tool is a method taking its parameters as keyword arguments.
        if name.startswith("_"):
            raise AttributeError(name)
        if self._names is None:
            self._names = {tool["name"] for tool in self.tools()}
        if name not in self._names:
            raise AttributeError("WebProbe has no tool named %r" % name)

        def tool(_origins=None, **arguments):
            return self.call(name, arguments, origins=_origins)

        tool.__name__ = name
        return tool

    # -- helpers -----------------------------------------------------

    def wait_for_task(self, task_id, timeout=3600.0, poll=2.0):
        """Wait until a scan or crawl task ends; returns its last status."""
        deadline = time.monotonic() + timeout
        while True:
            status = self.call("scan_status", {"id": task_id})
            state = str(status.get("state", "")).lower()
            if state in ("finished", "done", "cancelled", "failed", "completed"):
                return status
            if time.monotonic() > deadline:
                raise WebProbeError("task %s still %s after %ss" % (task_id, state, timeout))
            time.sleep(poll)


if __name__ == "__main__":
    import os
    import sys

    if len(sys.argv) < 2:
        sys.exit("usage: python3 webprobe.py TOOL [JSON]   (WEBPROBE_API, WEBPROBE_API_KEY)")
    client = WebProbe(
        os.environ.get("WEBPROBE_API", "http://127.0.0.1:8080"),
        key=os.environ.get("WEBPROBE_API_KEY", ""),
    )
    arguments = json.loads(sys.argv[2]) if len(sys.argv) > 2 else {}
    result = client.tools() if sys.argv[1] == "tools" else client.call(sys.argv[1], arguments)
    print(json.dumps(result, indent=2))
