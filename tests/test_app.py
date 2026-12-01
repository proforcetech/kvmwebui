from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

import app
from kvmedge.store import Store
from tests.test_model import example_config


class AppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.handle = tempfile.TemporaryDirectory()
        cls.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.server.store = Store(Path(cls.handle.name))
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.facts = mock.patch("kvmedge.discovery.host_facts", return_value={
            "available": False, "interfaces": [], "listening": [], "libvirt": {"networks": [], "domains": []},
        })
        cls.facts.start()
        cls.quiet = mock.patch.object(app.Handler, "log_message")
        cls.quiet.start()

    @classmethod
    def tearDownClass(cls):
        cls.facts.stop()
        cls.quiet.stop()
        cls.server.shutdown()
        cls.server.server_close()
        cls.handle.cleanup()

    def call(self, method, path, body=None, origin=True):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Host": f"127.0.0.1:{self.port}"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
            if origin:
                headers["Origin"] = f"http://127.0.0.1:{self.port}"
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        payload = response.read()
        connection.close()
        kind = response.getheader("Content-Type", "")
        return response.status, json.loads(payload) if kind.startswith("application/json") else payload

    def test_serves_module_files_only_from_static(self):
        self.assertEqual(self.call("GET", "/views.js")[0], 200)
        self.assertEqual(self.call("GET", "/../app.py")[0], 404)
        self.assertEqual(self.call("GET", "/missing.js")[0], 404)

    def test_validate_reports_field_errors_without_saving(self):
        before = self.call("GET", "/api/config")[1]["revision"]
        config = example_config()
        config["guests"][0]["mac"] = "bad"
        status, result = self.call("POST", "/api/validate", {"config": config})
        self.assertEqual(status, 200)
        self.assertEqual([(e["section"], e["field"]) for e in result["errors"]], [("guests", "mac")])
        self.assertEqual(self.call("GET", "/api/config")[1]["revision"], before)

    def test_writes_require_local_origin(self):
        status, _ = self.call("POST", "/api/validate", {"config": example_config()}, origin=False)
        self.assertEqual(status, 403)

    def test_null_body_gets_a_reply(self):
        status, _ = self.call("POST", "/api/validate", None)
        self.assertEqual(status, 403)  # No body means no Origin header was sent either.
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("POST", "/api/validate", body=b"null", headers={
            "Host": f"127.0.0.1:{self.port}", "Origin": f"http://127.0.0.1:{self.port}",
            "Content-Type": "application/json",
        })
        self.assertEqual(connection.getresponse().status, 422)
        connection.close()

    def test_save_history_and_restore(self):
        current = self.call("GET", "/api/config")[1]["revision"]
        config = example_config()
        status, saved = self.call("PUT", "/api/config", {"revision": current, "config": config})
        self.assertEqual(status, 200)
        config["routes"].clear()
        status, saved = self.call("PUT", "/api/config", {"revision": saved["revision"], "config": config})
        status, history = self.call("GET", "/api/revisions")
        self.assertEqual(history["revisions"][0]["revision"], saved["revision"])
        status, restored = self.call("POST", f"/api/revisions/{saved['revision'] - 1}/restore",
                                     {"revision": saved["revision"]})
        self.assertEqual(status, 200)
        self.assertEqual(len(restored["config"]["routes"]), 1)

    def test_invalid_save_returns_every_error(self):
        config = example_config()
        config["guests"][0]["ip"] = "10.0.0.5"
        config["routes"][0]["domain"] = "bad domain"
        revision = self.call("GET", "/api/config")[1]["revision"]
        status, result = self.call("PUT", "/api/config", {"revision": revision, "config": config})
        self.assertEqual(status, 422)
        self.assertEqual({e["field"] for e in result["errors"]}, {"ip", "domain"})


if __name__ == "__main__":
    unittest.main()
