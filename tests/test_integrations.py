import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from indraloom.mcp import serve


def request(method, **params):
    return json.dumps({"jsonrpc": "2.0", "id": 0, "method": method, "params": params})


def call(name, /, **arguments):
    return request("tools/call", name=name, arguments=arguments)


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def exchange(self, *messages):
        stream = io.StringIO("\n".join(messages))
        output = io.StringIO()
        with patch("sys.stdin", stream), patch("sys.stdout", output):
            serve(self.root)
        return [json.loads(line) for line in output.getvalue().splitlines()]

    def test_protocol(self):
        parse, init, listing, unknown, denied, bad = self.exchange(
            "{",
            request("initialize", protocolVersion="2025-03-26"),
            '{"jsonrpc":"2.0","method":"notifications/initialized"}',
            request("tools/list"),
            request("other"),
            call("run"),
            call("plan", root="/"),
        )
        self.assertEqual(parse["error"]["code"], -32700)
        self.assertEqual(init["id"], 0)
        self.assertEqual(init["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(
            {t["name"] for t in listing["result"]["tools"]},
            {
                "search",
                "catalog",
                "plan",
                "explain",
                "workflow_status",
                "inspect",
                "doctor",
                "suggest",
                "impact",
                "handoff",
                "assess",
                "obligations",
                "task_route",
                "task_status",
                "task_questions",
                "task_next",
                "integration_status",
            },
        )
        self.assertEqual(unknown["error"]["code"], -32601)
        for response in denied, bad:
            self.assertEqual(response["error"]["code"], -32602)

    def test_project(self):
        config = self.root / "indraloom.toml"
        config.write_text('version=1\n[[checks]]\nid="lint"\nkind="command"\nargv=["never-run"]\n')
        with patch("subprocess.Popen", side_effect=AssertionError):
            results = self.exchange(
                call("catalog"),
                call("search", query="testing.strategy"),
                call("plan"),
                call("explain", id="lint"),
                call("workflow_status", name="lifecycle"),
                call("inspect"),
                call("doctor"),
                call("suggest"),
                call("handoff", name="lifecycle"),
                call("explain", id="missing"),
            )
        self.assertTrue(results.pop()["result"]["isError"])
        for item in results:
            self.assertFalse(item["result"]["isError"], item)
        entries, hits, plan, check, status, inspected, doc, suggested, pkt = [
            json.loads(r["result"]["content"][0]["text"]) for r in results
        ]
        self.assertIn(hits[0], entries)
        self.assertEqual(hits[0]["id"], "testing.strategy")
        self.assertEqual(plan["checks"], [check])
        self.assertIn("ready", status)
        self.assertEqual(inspected["checks"], ["lint"])
        self.assertTrue(doc["ready_for_project"])
        self.assertIn("suggested_capabilities", suggested)
        self.assertEqual(pkt["step"], "discover")
        self.assertEqual(list(self.root.iterdir()), [config])
