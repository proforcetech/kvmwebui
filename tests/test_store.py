import json
from pathlib import Path
import tempfile
import unittest

from kvmedge.model import InvalidConfig
from kvmedge.store import StaleRevision, Store, UnknownRevision
from tests.test_model import legacy as old_shape, example_config


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.handle = tempfile.TemporaryDirectory()
        self.directory = Path(self.handle.name)
        self.store = Store(self.directory)
        self.data = example_config()

    def tearDown(self):
        self.handle.cleanup()

    def test_persists_and_prevents_stale_replacement(self):
        payload = {"revision": 0, "config": self.data}
        saved = self.store.update(payload)
        self.assertEqual(saved["revision"], 1)
        self.assertEqual(Store(self.directory).get(), saved)
        with self.assertRaises(StaleRevision):
            self.store.update(payload)
        self.assertEqual(self.store.get(), saved)

    def test_rejects_invalid_configuration_without_writing(self):
        self.data["guests"][0]["ip"] = "10.9.9.9"
        with self.assertRaises(InvalidConfig):
            self.store.update({"revision": 0, "config": self.data})
        self.assertEqual(self.store.get()["revision"], 0)

    def test_history_lists_changes_newest_first(self):
        self.store.update({"revision": 0, "config": self.data})
        self.data["routes"].clear()
        self.store.update({"revision": 1, "config": self.data})
        history = self.store.history()
        self.assertEqual([entry["revision"] for entry in history], [2, 1])
        self.assertEqual(history[0]["changes"], [{"kind": "removed", "text": "app.example.com → web:8080"}])
        self.assertTrue(history[1]["savedAt"].endswith("Z"))

    def test_restore_saves_old_configuration_as_new_revision(self):
        self.store.update({"revision": 0, "config": self.data})
        original = json.loads(json.dumps(self.data))
        self.data["routes"].clear()
        self.store.update({"revision": 1, "config": self.data})
        restored = self.store.restore(1, 2)
        self.assertEqual(restored["revision"], 3)
        self.assertEqual(restored["config"], original)
        with self.assertRaises(StaleRevision):
            self.store.restore(1, 2)
        with self.assertRaises(UnknownRevision):
            self.store.restore(99, 3)

    def test_history_is_pruned(self):
        store = Store(self.directory, max_history=2)
        for revision in range(4):
            self.data["forwards"][0]["externalPort"] = 3000 + revision
            store.update({"revision": revision, "config": self.data})
        self.assertEqual(store.revisions(), [3, 4])
        history = store.history()
        self.assertEqual(history[-1]["revision"], 3)
        self.assertIsNone(history[-1]["changes"])

    def test_upgrades_configuration_saved_before_history(self):
        legacy = old_shape(self.data)
        del legacy["network"]["publicAddress"]
        (self.directory / "config.json").write_text(json.dumps({"revision": 5, "config": legacy}))
        self.assertEqual(self.store.get()["config"]["network"]["publicAddress"], "")
        self.store.update({"revision": 5, "config": self.data})
        self.assertEqual(self.store.revisions(), [5, 6])
        self.assertIsNone(self.store.revision(5)["savedAt"])


if __name__ == "__main__":
    unittest.main()
