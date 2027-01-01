"""The app catalog (Phase 15g): templates, their checks, rendering, and the app's routes."""

from copy import deepcopy
from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

import app
from kvmedge import catalog
from kvmedge.catalog import BUILTIN, Catalog, CatalogError, check_template, made_from, render


def template(**extra):
    return {"format": catalog.FORMAT, "id": "notes", "name": "Notes", "version": 1,
            "compose": "services:\n  app:\n    image: example/notes:2.1\n    ports:\n      - 127.0.0.1:${PORT}:80\n"
                       "    environment:\n      SECRET: ${SECRET}\n      MODE: ${MODE:-fast}\n      PRICE: $$5\n",
            "parameters": [{"name": "PORT", "type": "port", "default": 8090},
                           {"name": "SECRET", "type": "secret", "length": 20},
                           {"name": "MODE", "type": "choice", "choices": ["fast", "safe"], "default": "safe"}],
            **extra}


class TemplateTests(unittest.TestCase):
    def test_the_built_in_templates_are_sound(self):
        for item in BUILTIN:
            check_template(item)
            rendered = render(item, {})
            self.assertIn("127.0.0.1:${HTTP_PORT}", rendered["compose"])  # Only on loopback, for a website.
            self.assertNotRegex(rendered["compose"], r"image: [^\n]*:latest|image: [a-z/-]+\n")  # Pinned.
            self.assertEqual(made_from(rendered["compose"]), (item["id"], item["version"]))

    def test_rendering_puts_values_in_the_env_and_makes_secrets(self):
        rendered = render(check_template(template()), {"PORT": "9000"})
        lines = rendered["env"].splitlines()
        self.assertEqual(lines[1:2] + lines[3:], ["PORT='9000'", "MODE='safe'"])
        secret = lines[2].split("=", 1)[1].strip("'")
        self.assertEqual(len(secret), 20)
        self.assertEqual(rendered["generated"], ["SECRET"])
        self.assertNotIn(secret, rendered["compose"])
        again = render(check_template(template()), {"SECRET": "a-long-enough-secret"})
        self.assertEqual((again["generated"], again["env"].splitlines()[2]), ([], "SECRET='a-long-enough-secret'"))

    def test_values_are_checked(self):
        checked = check_template(template())
        for values, field in (({"PORT": 80}, "PORT"), ({"PORT": 70000}, "PORT"), ({"SECRET": "short"}, "SECRET"),
                              ({"SECRET": "it's got a quote in"}, "SECRET"), ({"MODE": "reckless"}, "MODE"),
                              ({"NOPE": "x"}, None)):
            with self.assertRaises(CatalogError, msg=values) as caught:
                render(checked, values)
            self.assertEqual(caught.exception.field, field)
        kuma = next(item for item in BUILTIN if item["id"] == "uptime-kuma")
        with self.assertRaises(CatalogError):
            render(kuma, {"HOSTNAME": "not a hostname"})
        self.assertEqual(render(kuma, {"HOSTNAME": "Status.Example.com"})["website"],
                         {"hostname": "status.example.com", "port": 3001, "service": "kuma"})
        self.assertIsNone(render(kuma, {})["website"])

    def test_templates_are_checked_when_imported(self):
        bad = [
            ({"id": "Bad Id"}, "id"),
            ({"version": 0}, "version"),
            ({"compose": "nothing"}, "compose"),
            ({"compose": "services:\n  a:\n    image: x:1\n    command: echo ${UNDECLARED}\n"}, "compose"),
            ({"parameters": [{"name": "lower", "type": "text"}]}, "parameters[0]"),
            ({"parameters": [{"name": "A", "type": "secret", "default": "x" * 20}]}, "parameters[0]"),
            ({"parameters": [{"name": "A", "type": "port", "default": 443}]}, "parameters[0]"),
            ({"parameters": [{"name": "A", "type": "text", "evil": True}]}, "parameters[0]"),
            ({"website": {"port": "MODE", "hostname": "PORT", "service": "app"}}, "website"),
            ({"format": "something-else/9"}, "format"),
        ]
        for change, field in bad:
            with self.assertRaises(CatalogError, msg=change) as caught:
                check_template({**template(), **change})
            self.assertEqual(caught.exception.field, field, change)
        with self.assertRaises(CatalogError):
            check_template({**template(), "extra": 1})
        self.assertIn("$$5", check_template(template())["compose"])  # A literal $ isn't a variable.


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.catalog = Catalog(Path(self.dir.name) / "catalog.json")

    def test_import_replace_export_and_remove(self):
        added, replaced = self.catalog.add(template())
        self.assertEqual((added["id"], replaced), ("notes", None))
        self.assertEqual(oct((Path(self.dir.name) / "catalog.json").stat().st_mode & 0o777), "0o600")
        added, replaced = self.catalog.add(template(version=2, name="Notes 2"))
        self.assertEqual(replaced, 1)
        self.assertEqual([item["name"] for item in self.catalog.list() if not item["builtin"]], ["Notes 2"])
        exported = self.catalog.export("notes")
        self.assertEqual((exported["format"], exported["version"]), (catalog.FORMAT, 2))
        self.assertEqual(check_template(exported)["name"], "Notes 2")
        self.catalog.remove("notes")
        self.assertEqual([item["id"] for item in self.catalog.list()], [item["id"] for item in BUILTIN])

    def test_built_in_templates_cant_be_replaced_or_removed(self):
        with self.assertRaises(CatalogError):
            self.catalog.add(template(id="gitea"))
        with self.assertRaises(CatalogError):
            self.catalog.remove("gitea")
        self.assertEqual(self.catalog.export("gitea")["id"], "gitea")

    def test_a_hand_edited_file_keeps_what_still_checks(self):
        (Path(self.dir.name) / "catalog.json").write_text(json.dumps({"templates": [template(), {"id": "broken"}]}))
        self.assertEqual([item["id"] for item in self.catalog.imported()], ["notes"])


class AppTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        self.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        app.setup(self.server, self.root / "ui", self.root / "missing.sock")
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        quiet = mock.patch.object(app.Handler, "log_message")
        quiet.start()
        self.addCleanup(quiet.stop)

    def call(self, method, path, body=None):
        host = f"127.0.0.1:{self.server.server_port}"
        headers = {"Host": host}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers.update({"Content-Type": "application/json", "Origin": f"http://{host}"})
        connection = HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        payload = response.read()
        disposition = response.getheader("Content-Disposition")
        connection.close()
        return response.status, json.loads(payload), disposition

    def test_list_render_import_export_and_remove(self):
        status, answer, _ = self.call("GET", "/api/catalog")
        self.assertEqual((status, [item["id"] for item in answer["templates"]][:1]), (200, ["whoami"]))
        status, answer, _ = self.call("POST", "/api/catalog/render", {"id": "gitea", "values": {"HTTP_PORT": 3300}})
        self.assertEqual(status, 200)
        self.assertIn("HTTP_PORT='3300'", answer["env"])
        self.assertEqual(answer["generated"], ["DB_PASSWORD"])
        status, answer, _ = self.call("POST", "/api/catalog/render", {"id": "gitea", "values": {"HTTP_PORT": 443}})
        self.assertEqual((status, answer["field"]), (422, "HTTP_PORT"))
        status, answer, _ = self.call("POST", "/api/catalog/import", {"template": template()})
        self.assertEqual((status, answer["template"]["id"]), (200, "notes"))
        status, exported, disposition = self.call("GET", "/api/catalog/export?id=notes")
        self.assertEqual((status, exported["id"]), (200, "notes"))
        self.assertIn('filename="notes.kvm-edge-template.json"', disposition)
        self.assertEqual(self.call("POST", "/api/catalog/remove", {"id": "notes"})[0], 200)
        self.assertEqual(self.call("GET", "/api/catalog/export?id=notes")[0], 404)
        events = [json.loads(line) for line in (self.root / "ui" / "audit.jsonl").read_text().splitlines()]
        self.assertEqual([event["action"] for event in events], ["catalog.import", "catalog.remove"])
        self.assertNotIn("compose", json.dumps(events))


if __name__ == "__main__":
    unittest.main()
