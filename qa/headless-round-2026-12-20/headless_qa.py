#!/usr/bin/env python3
"""Headless QA round: REST API, CLI, MCP server and SDKs against a local fixture.

Everything is loopback-only: the fixture origin (qa/uat/fixtures/local_origin.py)
on 127.0.0.1:17666, a headless REST API instance on 18090 (proxy 18080), an
MCP server on stdio (its own proxy on 18082), and one-shot CLI commands.

Usage:
    python3 qa/headless-round-2026-12-20/headless_qa.py \
        [--headless PATH] [--mcp PATH] [--log FILE]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
API_PORT = 18090
PROXY_PORT = 18080
MCP_PROXY_PORT = 18082
ORIGIN_PORT = 17666
KEY = "qa-secret-20261220"
ORIGIN = f"http://127.0.0.1:{ORIGIN_PORT}/"
BASE = f"http://127.0.0.1:{API_PORT}"

results: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  {detail}" if detail else ""), flush=True)


def opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http(method: str, url: str, body=None, timeout=30.0):
    """Return (status, parsed_json_or_text). Never raises HTTPError."""
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with opener().open(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", "replace")
            try:
                return resp.status, json.loads(text)
            except ValueError:
                return resp.status, text
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(text)
        except ValueError:
            return e.code, text


def port_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) == 0


def wait_port(port: int, timeout: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if port_open(port):
            return True
        time.sleep(0.2)
    return False


def call_tool(name: str, args: dict, origins=None, timeout=60.0):
    body = {"tool": name, "args": args}
    if origins is not None:
        body["origins"] = origins
    return http("POST", f"{BASE}/{KEY}/v0.1/tools/call", body, timeout)


def run(cmd, env=None, timeout=180, cwd=None):
    e = os.environ.copy()
    e.update(env or {})
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=e, cwd=cwd)
    return p.returncode, p.stdout, p.stderr


class Mcp:
    def __init__(self, binary: str, env: dict, log_path: Path):
        self.log_path = log_path
        self.proc = subprocess.Popen(
            [binary],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=log_path.open("wb"),
            text=True,
            env={**os.environ, **env},
        )
        self.next_id = 0

    def send(self, method: str, params=None, notify=False):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        if not notify:
            self.next_id += 1
            msg["id"] = self.next_id
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        if notify:
            return None
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("MCP server closed stdout")
            line = line.strip()
            if not line:
                continue
            reply = json.loads(line)
            if reply.get("id") == self.next_id:
                return reply
        raise TimeoutError(f"no MCP reply to {method}")

    def call_tool(self, name: str, args: dict):
        return self.send("tools/call", {"name": name, "arguments": args})

    def close(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def mcp_text(reply: dict) -> str:
    """Concatenated text content from an MCP tools/call result."""
    result = reply.get("result", {})
    content = result.get("content", [])
    return "".join(part.get("text", "") for part in content if isinstance(part, dict))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--headless", default=str(ROOT / "app/target/debug/webprobe-headless"))
    ap.add_argument("--mcp", default=str(ROOT / "app/target/debug/webprobe-mcp"))
    ap.add_argument("--work", default="/tmp/opencode/qa-headless-2026-12-20")
    ap.add_argument("--log", default=str(ROOT / "qa/headless-round-2026-12-20/qa.log"))
    args = ap.parse_args()

    work = Path(args.work)
    if work.exists():
        shutil.rmtree(work)
    (work / "home/.config").mkdir(parents=True)
    log_lines: list[str] = []

    headless = args.headless
    if not os.path.exists(headless):
        print(f"missing headless binary: {headless}", file=sys.stderr)
        return 2

    base_env = {
        "HOME": str(work / "home"),
        "XDG_CONFIG_HOME": str(work / "home/.config"),
        "WEBPROBE_API_KEY": KEY,
    }

    procs: list[subprocess.Popen] = []
    try:
        # ---- fixture origin -------------------------------------------------
        origin_log = work / "origin.log"
        origin = subprocess.Popen(
            [sys.executable, str(ROOT / "qa/uat/fixtures/local_origin.py"), "--port", str(ORIGIN_PORT)],
            stdout=origin_log.open("wb"),
            stderr=subprocess.STDOUT,
        )
        procs.append(origin)
        ok = wait_port(ORIGIN_PORT)
        record("fixture_origin_up", ok, f"127.0.0.1:{ORIGIN_PORT}")
        if not ok:
            return 1

        # ---- REST API -------------------------------------------------------
        api_out = work / "api.out"
        api = subprocess.Popen(
            [
                headless,
                "api",
                "--port",
                str(API_PORT),
                "--key-env",
                "WEBPROBE_API_KEY",
                "--proxy-port",
                str(PROXY_PORT),
            ],
            stdout=api_out.open("wb"),
            stderr=subprocess.STDOUT,
            env={**os.environ, **base_env},
        )
        procs.append(api)
        if not wait_port(API_PORT, 25):
            print((work / "api.out").read_text(errors="replace")[-2000:], file=sys.stderr)
            record("api_up", False, "port 18090 did not open")
            return 1
        record("api_up", True, f"api :{API_PORT}, proxy :{PROXY_PORT}")

        # API: auth guards
        code, _ = http("GET", f"{BASE}/v0.1/tools")
        record("api_no_key_403", code == 403, f"status {code}")
        code, _ = http("GET", f"{BASE}/wrong-key/v0.1/tools")
        record("api_wrong_key_403", code == 403, f"status {code}")

        # API: happy paths
        code, tools_body = http("GET", f"{BASE}/{KEY}/v0.1/tools")
        tools = tools_body.get("tools", []) if isinstance(tools_body, dict) else []
        record("api_tools_list", code == 200 and len(tools) > 20, f"status {code}, tools {len(tools)}")
        tool_names = {t.get("name") for t in tools}

        code, body = call_tool("project_info", {})
        record(
            "api_tool_call_project_info",
            code == 200 and isinstance(body, dict) and body.get("ok") is True,
            f"status {code}, ok {body.get('ok') if isinstance(body, dict) else body}",
        )
        code, body = call_tool("decode", {"ops": "base64-decode", "input": "aGVsbG8="})
        record(
            "api_tool_call_decode",
            code == 200 and isinstance(body, dict) and body.get("ok") is True and "hello" in str(body.get("content")),
            str(body.get("content"))[:60] if isinstance(body, dict) else str(body)[:60],
        )

        code, body = call_tool("scope_add_urls", {"urls": [ORIGIN]})
        record("api_scope_add_urls", code == 200 and isinstance(body, dict) and body.get("ok") is True)

        req_text = (
            "GET /seed/plain HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{ORIGIN_PORT}\r\n"
            "Connection: close\r\n\r\n"
        )
        code, body = call_tool(
            "send_one",
            {"host": "127.0.0.1", "port": ORIGIN_PORT, "request": req_text},
            origins=[ORIGIN],
        )
        content = str(body.get("content", "")) if isinstance(body, dict) else str(body)
        record(
            "api_send_one_in_scope",
            code == 200 and "200" in content and "WebProbe UAT seed" in content,
            f"status {code}, content head {content[:70]!r}",
        )

        code, body = call_tool(
            "send_one",
            {"host": "127.0.0.1", "port": ORIGIN_PORT, "request": req_text},
        )
        content = str(body.get("content", "")) if isinstance(body, dict) else str(body)
        refused = "ScopeRejected" in content or "scope" in content.lower() or "refus" in content.lower()
        record("api_send_one_no_origins_refused", code == 200 and refused, content[:90])

        code, body = http("GET", f"{BASE}/{KEY}/v0.1/dashboard/data")
        record("api_dashboard_data", code == 200 and isinstance(body, dict), f"status {code}")

        code, body = http("GET", f"{BASE}/{KEY}/v0.1/knowledge_base/issue_definitions")
        n = len(body) if isinstance(body, (list, dict)) else 0
        record("api_issue_definitions", code == 200 and n > 0, f"status {code}, len {n}")

        code, body = http("GET", f"{BASE}/{KEY}/v0.1/openapi.json")
        paths = list(body.get("paths", {})) if isinstance(body, dict) else []
        record("api_openapi_json", code == 200 and any("tools" in p for p in paths), f"status {code}, {len(paths)} paths")

        # API: proxy listener
        req = urllib.request.Request(ORIGIN + "seed/plain")
        try:
            with opener_proxy(PROXY_PORT).open(req, timeout=10) as resp:
                data = resp.read().decode("utf-8", "replace")
                status = resp.status
        except Exception as e:  # noqa: BLE001
            status, data = 0, str(e)
        record(
            "api_proxy_get",
            status == 200 and "WebProbe UAT seed" in data,
            f"status {status}",
        )

        # API: scan endpoint
        code, _ = http("POST", f"{BASE}/{KEY}/v0.1/scan", {})
        record("api_scan_missing_urls_400", code == 400, f"status {code}")
        code, body = http("POST", f"{BASE}/{KEY}/v0.1/scan", {"urls": [ORIGIN + "seed/html"]})
        task_id = body.get("task_id") if isinstance(body, dict) else None
        record("api_scan_start", code == 201 and task_id is not None, f"status {code}, task {task_id}")
        scan_status = None
        events = []
        if task_id:
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                code, body = http("GET", f"{BASE}/{KEY}/v0.1/scan/{task_id}")
                if code == 200 and isinstance(body, dict):
                    scan_status = body.get("scan_status")
                    events = body.get("issue_events") or []
                    if scan_status in ("succeeded", "failed"):
                        break
                time.sleep(0.5)
        record(
            "api_scan_completes",
            scan_status == "succeeded" and isinstance(events, list),
            f"status {scan_status}, events {len(events)}",
        )
        code, body = http("GET", f"{BASE}/{KEY}/v0.1/scan/999")
        record("api_scan_unknown_task", code >= 400, f"status {code}")

        # ---- CLI ------------------------------------------------------------
        env_api = {
            **base_env,
            "WEBPROBE_API": BASE,
        }
        rc, out, err = run([headless, "tools", "--api", BASE, "--key-env", "WEBPROBE_API_KEY"], env=base_env)
        try:
            cli_tools = json.loads(out).get("tools", [])
        except ValueError:
            cli_tools = []
        record(
            "cli_tools_match_api",
            rc == 0 and len(cli_tools) == len(tools),
            f"rc {rc}, tools {len(cli_tools)}",
        )

        rc, out, err = run([headless, "tool", "project_info", "--api", BASE, "--key-env", "WEBPROBE_API_KEY"], env=base_env)
        try:
            body = json.loads(out)
        except ValueError:
            body = {}
        record(
            "cli_tool_api_project_info",
            rc == 0 and body.get("ok") is True,
            f"rc {rc}, ok {body.get('ok')}",
        )

        rc, out, err = run(
            [headless, "tool", "decode", json.dumps({"ops": "base64-decode", "input": "aGVsbG8="})],
            env=base_env,
        )
        record("cli_tool_oneshot_decode", rc == 0 and "hello" in out, f"rc {rc}, out {out[:60]!r}")

        rc, out, err = run([headless, "decode", "--list"], env=base_env)
        listed = [x for x in out.replace(",", "\n").splitlines() if x.strip()]
        record("cli_decode_list", rc == 0 and any("base64" in x for x in listed), f"rc {rc}, ops {len(listed)}")

        rc, out, err = run([headless, "decode", "base64-encode", "--input", "hello"], env=base_env)
        record("cli_decode_encode", rc == 0 and "aGVsbG8=" in out, f"rc {rc}, out {out.strip()[:40]!r}")

        rc, out, err = run([headless, "--version"], env=base_env)
        record("cli_version", rc == 0 and len(out.strip()) > 0, out.strip()[:60])

        rc, out, err = run([headless, "openapi"], env=base_env)
        try:
            doc = json.loads(out)
            ok = rc == 0 and "paths" in doc
        except ValueError:
            ok = False
        record("cli_openapi", ok, f"rc {rc}")

        rc, out, err = run([headless, "scan", "--list-checks"], env=base_env)
        record("cli_scan_list_checks", rc == 0 and len(out.splitlines()) > 5, f"rc {rc}, lines {len(out.splitlines())}")

        # one-shot scan of the local fixture with reports and project
        report_html = work / "cli-report.html"
        junit = work / "cli-junit.xml"
        project = work / "cli.burp"
        rc, out, err = run(
            [
                headless,
                "scan",
                ORIGIN + "seed/html",
                "--extra-checks",
                "--report",
                str(report_html),
                "--junit",
                str(junit),
                "--project",
                str(project),
            ],
            env=base_env,
            timeout=240,
        )
        ok = (
            report_html.exists()
            and report_html.stat().st_size > 100
            and junit.exists()
            and project.exists()
            and project.stat().st_size > 0
        )
        record(
            "cli_scan_local_fixture_reports",
            ok,
            f"rc {rc}, html {report_html.stat().st_size if report_html.exists() else 0}B, "
            f"junit {junit.exists()}, project {project.stat().st_size if project.exists() else 0}B",
        )
        log_lines.append("--- cli scan stdout ---\n" + out[-3000:] + "\n--- stderr ---\n" + err[-2000:])

        # discover against local fixture
        wordlist = work / "words.txt"
        wordlist.write_text("\n".join(["seed/plain", "seed/html", "robots.txt", "definitely-not-here"]) + "\n")
        rc, out, err = run(
            [headless, "discover", ORIGIN, "--wordlist", str(wordlist), "--json", "--threads", "4"],
            env=base_env,
            timeout=120,
        )
        try:
            lines = [json.loads(line) for line in out.splitlines() if line.strip().startswith("{")]
        except ValueError:
            lines = []
        record("cli_discover_local", rc == 0 and len(lines) > 0, f"rc {rc}, results {len(lines)}")

        # one-shot proxy
        proxy_log = work / "cli-proxy.log"
        oneshot_proxy = subprocess.Popen(
            [headless, "proxy", "--port", "18081", "--seconds", "15"],
            stdout=proxy_log.open("wb"),
            stderr=subprocess.STDOUT,
            env={**os.environ, **base_env},
        )
        procs.append(oneshot_proxy)
        up = wait_port(18081, 15)
        pstatus, pdata = 0, ""
        if up:
            try:
                with opener_proxy(18081).open(ORIGIN + "seed/json", timeout=8) as resp:
                    pdata = resp.read().decode()
                    pstatus = resp.status
                time.sleep(0.5)
            except Exception as e:  # noqa: BLE001
                pdata = str(e)
        record(
            "cli_proxy_oneshot",
            pstatus == 200 and "webprobe-local-origin-v1" in pdata,
            f"proxy up {up}, status {pstatus}",
        )
        try:
            oneshot_proxy.wait(timeout=20)
        except subprocess.TimeoutExpired:
            oneshot_proxy.kill()
        log_lines.append("--- cli proxy log ---\n" + proxy_log.read_text(errors="replace")[-1500:])

        # ---- MCP ------------------------------------------------------------
        mcp_env = dict(base_env)
        mc = Mcp(args.mcp, mcp_env, work / "mcp.err")
        try:
            reply = mc.send("initialize", {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "qa-round", "version": "1"},
            })
            record(
                "mcp_initialize",
                "result" in reply and "serverInfo" in reply.get("result", {}),
                json.dumps(reply.get("result", {}).get("serverInfo", {}))[:80],
            )
            mc.send("notifications/initialized", notify=True)
            reply = mc.send("tools/list")
            mtools = reply.get("result", {}).get("tools", [])
            record("mcp_tools_list", len(mtools) == len(tools), f"tools {len(mtools)} vs api {len(tools)}")

            reply = mc.call_tool("project_info", {})
            txt = mcp_text(reply)
            record("mcp_call_project_info", "result" in reply and len(txt) > 0, txt[:60])

            reply = mc.call_tool("decode", {"ops": "base64-decode", "input": "aGVsbG8="})
            txt = mcp_text(reply)
            record("mcp_call_decode", "hello" in txt, txt[:60])

            reply = mc.call_tool("proxy_start", {"port": MCP_PROXY_PORT})
            txt = mcp_text(reply)
            record("mcp_proxy_start", str(MCP_PROXY_PORT) in txt or "port" in txt.lower(), txt[:80])

            reply = mc.call_tool("scope_add_urls", {"urls": [ORIGIN]})
            record("mcp_scope_add_urls", "result" in reply and not reply.get("result", {}).get("isError"))

            reply = mc.call_tool("send_one", {
                "host": "127.0.0.1",
                "port": ORIGIN_PORT,
                "request": req_text,
                "_origins": [ORIGIN],
            })
            txt = mcp_text(reply)
            record("mcp_send_one_in_scope", "200" in txt and "WebProbe UAT seed" in txt, txt[:70])

            # MCP proxy listener works
            mstatus, mdata = 0, ""
            try:
                with opener_proxy(MCP_PROXY_PORT).open(ORIGIN + "seed/plain", timeout=8) as resp:
                    mdata = resp.read().decode()
                    mstatus = resp.status
            except Exception as e:  # noqa: BLE001
                mdata = str(e)
            record("mcp_proxy_get", mstatus == 200 and "WebProbe UAT seed" in mdata, f"status {mstatus}")

            reply = mc.call_tool("there_is_no_such_tool", {})
            is_err = "error" in reply or reply.get("result", {}).get("isError") is True
            record("mcp_unknown_tool_refused", is_err, json.dumps(reply)[:100])
        finally:
            mc.close()
            time.sleep(0.3)

        # ---- Python SDK -----------------------------------------------------
        sdk = ROOT / "app/sdk/python/webprobe.py"
        sdk_env = {**base_env, "WEBPROBE_API": BASE}
        rc, out, err = run([sys.executable, str(sdk), "tools"], env=sdk_env)
        try:
            py_tools = json.loads(out)
        except ValueError:
            py_tools = []
        record("sdk_py_cli_tools", rc == 0 and isinstance(py_tools, list) and len(py_tools) == len(tools),
               f"rc {rc}, tools {len(py_tools)}")

        sdk_script = work / "sdk_live.py"
        sdk_script.write_text(f"""
import json, sys
sys.path.insert(0, {str(sdk.parent)!r})
from webprobe import WebProbe, WebProbeError

wp = WebProbe({BASE!r}, key={KEY!r}, origins=[{ORIGIN!r}])
tools = wp.tools()
print("tools", len(tools))
pi = wp.project_info()
print("project_info", type(pi).__name__, sorted(pi)[:5] if isinstance(pi, dict) else pi)
d = wp.call("decode", {{"ops": "base64-decode", "input": "aGVsbG8="}})
print("decode", rep(d))
env = wp.call_raw("project_info", {{}})
print("call_raw_keys", sorted(env)[:6])
try:
    wp.call("no_such_tool", {{}})
    print("error_new", "MISSING")
except WebProbeError as e:
    print("error_raised", str(e)[:60])
oa = wp.openapi()
print("openapi_paths", len(oa.get("paths", {{}})))
dash = wp.dashboard()
print("dashboard", type(dash).__name__)
defs = wp.issue_definitions()
print("defs", type(defs).__name__, len(defs) if hasattr(defs, "__len__") else "")
r = wp.call("send_one", {{"host": "127.0.0.1", "port": {ORIGIN_PORT}, "request": {req_text!r}}})
print("send_one", str(r)[:60].replace("\\n", " "))
""".replace("rep(d)", "d"))
        rc, out, err = run([sys.executable, str(sdk_script)], env=base_env)
        log_lines.append("--- sdk python output ---\n" + out + "\n" + err)
        record(
            "sdk_py_live",
            rc == 0 and "decode {'result': 'hello'}" in out and "error_raised" in out and "send_one" in out,
            f"rc {rc}, {out.strip().splitlines()[:3]}",
        )

        # ---- Rust SDK -------------------------------------------------------
        rust_env = {
            **base_env,
            "RUSTUP_HOME": "/root/.rustup",
            "CARGO_HOME": "/root/.cargo",
            "CARGO_TARGET_DIR": str(work / "rust-target"),
        }
        rc, out, err = run(
            ["cargo", "test", "-p", "webprobe-sdk", "--locked", "--offline"],
            env=rust_env,
            timeout=300,
            cwd=str(ROOT / "app"),
        )
        record("sdk_rust_unit_tests", rc == 0, f"rc {rc}, {(out + err).strip().splitlines()[-1] if (out + err).strip() else ''}")

        # live Rust SDK: tiny scratch crate with a path dependency on app/sdk
        scratch = work / "rust-sdk-live"
        (scratch / "src").mkdir(parents=True, exist_ok=True)
        (scratch / "Cargo.toml").write_text(
            f"""[package]
name = "sdk-live"
version = "0.0.0"
edition = "2021"

[dependencies]
webprobe-sdk = {{ path = "{ROOT / 'app/sdk'}" }}
serde_json = "1"
"""
        )
        # Rust string literals are double-quoted: JSON-encode the Python values
        # (their escapes are valid Rust escapes for these plain ASCII strings).
        rust_str = json.dumps
        (scratch / "src/main.rs").write_text(
            f"""
fn main() {{
    let c = webprobe_sdk::Client::new({rust_str(BASE)}, {rust_str(KEY)});
    let tools = c.tools().expect("tools");
    let n = tools["tools"].as_array().map(|a| a.len()).unwrap_or(0);
    println!("tools {{}}", n);
    let pi = c.call("project_info", serde_json::json!({{}})).expect("call");
    println!("ok {{}} tool {{}}", pi["ok"], pi["tool"]);
    let dec = c.call("decode", serde_json::json!({{"ops":"base64-decode","input":"aGVsbG8="}})).expect("decode");
    println!("content {{}}", dec["content"]);
    let sent = c.call_in_scope("send_one", serde_json::json!({{
        "host": "127.0.0.1", "port": {ORIGIN_PORT},
        "request": {rust_str(req_text)}
    }}), &[ {rust_str(ORIGIN)}.to_string() ]).expect("send_one");
    println!("send_ok {{}}", sent["content"].as_str().unwrap_or("").contains("WebProbe UAT seed"));
    let oa = c.openapi().expect("openapi");
    println!("openapi {{}}", oa["paths"].is_object());
}}
"""
        )
        rc, out, err = run(
            ["cargo", "run", "--quiet", "--offline"],
            env=rust_env,
            timeout=240,
            cwd=str(scratch),
        )
        log_lines.append("--- sdk rust live stdout ---\n" + out + "\n--- stderr ---\n" + err[-1500:])
        record(
            "sdk_rust_live",
            rc == 0 and "hello" in out and "send_ok true" in out and "openapi true" in out,
            f"rc {rc}, {out.strip().splitlines()[-2:] if out.strip() else err[-120:]}",
        )

    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
        log_lines.append("--- api out ---\n" + (work / "api.out").read_text(errors="replace")[-1500:] if (work / "api.out").exists() else "")

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\n{passed}/{total} checks passed")
    log = Path(args.log)
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("w") as f:
        f.write(f"headless QA round 2026-12-20: {passed}/{total} checks passed\n\n")
        for name, ok, detail in results:
            f.write(f"{'PASS' if ok else 'FAIL'} {name}  {detail}\n")
        f.write("\n" + "\n".join(log_lines))
    return 0 if passed == total else 1


def opener_proxy(port: int):
    return urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}"}))


if __name__ == "__main__":
    raise SystemExit(main())
