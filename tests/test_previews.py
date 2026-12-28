"""Previews of dangerous changes, the confirmations bound to them, and the checks every request gets."""

import grp
from http.client import HTTPConnection
import json
import os
import socket
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

import app
from kvmedge import previews, reviews, vms
from kvmedge.agent import Agent, AgentServer, COMMANDS
from kvmedge.applier import Applier
from kvmedge.docker import DockerError
from kvmedge.machines import Machines
from kvmedge.reviews import Reviews
from kvmedge.snapshots import Snapshots
from kvmedge.tasks import Task, Tasks
from kvmedge.volumes import Storage
from tests.fakes import FakeHost, FakeLibvirt

WEB = "11111111-2222-3333-4444-555555555555"


class Clock:
    def __init__(self):
        self.value = 100.0

    def __call__(self):
        return self.value


class ReviewTests(unittest.TestCase):
    def test_a_confirmation_works_once_for_exactly_what_was_reviewed(self):
        clock = Clock()
        held = Reviews(clock=clock)
        arguments = {"uuid": WEB, "disks": ["vda"]}
        token = held.issue("me", "vm-delete", arguments, "d1")
        self.assertIsNone(held.redeem(token, "me", "vm-delete", {"uuid": WEB, "disks": []}))  # Used up, too.
        for owner, command, changed in (("someone else", "vm-delete", arguments), ("me", "volume-delete", arguments),
                                        ("me", "vm-delete", {"uuid": WEB, "disks": []})):
            token = held.issue("me", "vm-delete", arguments, "d1")
            with self.subTest(owner=owner, command=command, arguments=changed):
                self.assertIsNone(held.redeem(token, owner, command, changed))
        token = held.issue("me", "vm-delete", arguments, "d1")
        self.assertEqual(held.redeem(token, "me", "vm-delete", dict(reversed(list(arguments.items())))), "d1")
        token = held.issue("me", "vm-delete", arguments, "d1")
        clock.value += reviews.SECONDS
        self.assertIsNone(held.redeem(token, "me", "vm-delete", arguments))
        self.assertIsNone(held.redeem(None, "me", "vm-delete", arguments))

    def test_only_so_many_are_kept(self):
        held = Reviews()
        first = held.issue("me", "docker-prune", {"what": "images"}, "d")
        for _ in range(reviews.MOST):
            held.issue("me", "docker-prune", {"what": "images"}, "d")
        self.assertEqual(len(held.held), reviews.MOST)
        self.assertIsNone(held.redeem(first, "me", "docker-prune", {"what": "images"}))


class FieldTypeTests(unittest.TestCase):
    def test_every_field_sent_to_the_agent_has_a_type(self):
        fields = set(app.VM_CREATE[1]) | {"upload"}
        for table in (app.STORAGE_ACTIONS, app.BACKUP_ACTIONS, app.DOCKER_ACTIONS):
            for _, defaults in table.values():
                fields |= set(defaults)
        for _, defaults in app.VM_ACTIONS.values():
            fields |= set(defaults)
        self.assertEqual(fields - set(app.FIELD_TYPES), set())

    def test_types_are_exact(self):
        self.assertIsNone(app.type_problem({"sizeGiB": 4, "autostart": True, "name": None, "destination": {"id": "x"}}))
        self.assertIsNone(app.type_problem({"destination": "nas", "unknown": object()}))
        for payload, message in (({"sizeGiB": True}, "sizeGiB must be a whole number."),
                                 ({"autostart": 1}, "autostart must be true or false."),
                                 ({"sizeGiB": 4.5}, "sizeGiB must be a whole number."),
                                 ({"disks": "vda"}, "disks must be a list."),
                                 ({"destination": 7}, "destination must be text or an object.")):
            with self.subTest(payload=payload):
                self.assertEqual(app.type_problem(payload), (next(iter(payload)), message))

    def test_every_previewed_command_has_a_path(self):
        found = {app.Handler.previewable(path)[0] for path in
                 [*app.STORAGE_ACTIONS, *app.DOCKER_ACTIONS, *app.HOST_ACTIONS,
                  *(f"/api/vms/{WEB}/{ending}" for ending in app.VM_ACTIONS)]
                 if app.Handler.previewable(path)}
        self.assertEqual(found, set(previews.PREVIEWED))
        for command in previews.PREVIEWED:
            self.assertIn(command, COMMANDS)


class AgentPreviewTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", WEB, disks=[("vda", "/images/web.qcow2", "disk", "qcow2"),
                                            ("vdb", "/images/data.qcow2", "disk", "qcow2")])
        self.libvirt.add_volume("/images/web.qcow2")
        self.libvirt.add_volume("/images/data.qcow2")
        self.libvirt.add_volume("/images/spare.qcow2")
        machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 4, "memoryMiB": 8192}, log=lambda _: None)
        self.agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), self.root / "ui", self.root / "agent" / "state.json", 60,
                           machines=machines, storage=Storage(self.libvirt.run, self.root / "uploads", log=lambda _: None),
                           tasks=Tasks(log=lambda _: None))
        self.agent.snapshots = Snapshots(machines, memory_dir=self.root / "memory", log=lambda _: None)
        self.addCleanup(self.agent.stop)

    def preview(self, action, **arguments):
        reply = self.agent.handle({"command": "preview", "action": action, "arguments": arguments})
        self.assertTrue(reply["ok"], reply)
        return reply

    def changes(self, reply):
        return [(change["effect"], change["text"]) for change in reply["impact"]["changes"]]

    def test_deleting_a_vm(self):
        self.agent.backups.data["schedules"]["s"] = {"id": "s", "name": "Nightly", "vms": [WEB]}
        reply = self.preview("vm-delete", uuid=WEB, disks=["vda"])
        self.assertEqual(self.changes(reply), [
            ("delete", "web's definition in libvirt, its firmware variables and saved state"),
            ("delete", "Disk vda: /images/web.qcow2"), ("keep", "Disk vdb: /images/data.qcow2"),
            ("keep", "Its backups, wherever they're kept")])
        self.assertEqual(reply["impact"]["warnings"], ["Backup schedule Nightly skips it from now on."])
        self.assertEqual(len(reply["digest"]), 64)
        self.assertEqual(self.preview("vm-delete", uuid=WEB, disks=["vda"])["digest"], reply["digest"])
        self.assertNotEqual(self.preview("vm-delete", uuid=WEB, disks=[])["digest"], reply["digest"])
        # The change rechecks just before it's made.
        self.agent.handle({"command": "vm-power", "uuid": WEB, "action": "start"})
        refused = self.agent.handle({"command": "vm-delete", "uuid": WEB, "disks": ["vda"],
                                     "context": {"expect": reply["digest"]}})
        self.assertEqual((refused["ok"], refused["changed"]), (False, True))
        self.assertIn("Shut down web", refused["error"])
        self.assertIn("/images/web.qcow2", self.libvirt.volumes)
        self.agent.handle({"command": "vm-power", "uuid": WEB, "action": "forceoff"})
        done = self.agent.handle({"command": "vm-delete", "uuid": WEB, "disks": ["vda"], "context": {"expect": reply["digest"]}})
        self.assertTrue(done["ok"], done)

    def test_what_blocks_a_change_is_said_and_nothing_can_be_confirmed(self):
        self.agent.handle({"command": "vm-power", "uuid": WEB, "action": "start"})
        reply = self.preview("vm-delete", uuid=WEB, disks=[])
        self.assertEqual((reply["impact"], reply["digest"]), (None, None))
        self.assertIn("Shut down web", reply["blockers"][0])
        task = self.agent.tasks.add(Task("Back up web to NAS", {f"vm:{WEB}": "shared"}))
        self.assertIn("Back up web to NAS", self.preview("vm-snapshot-revert", uuid=WEB, name="s1")["blockers"][0])
        self.agent.tasks.finish(task, "done")

    def test_reverting_to_a_snapshot(self):
        self.agent.handle({"command": "vm-snapshot-create", "uuid": WEB, "name": "s1", "description": "",
                           "memory": None, "quiesce": None})
        reply = self.preview("vm-snapshot-revert", uuid=WEB, name="s1")
        self.assertEqual(self.changes(reply), [
            ("change", "web's disks and settings go back to snapshot s1"),
            ("delete", "Everything changed in web since that snapshot, unless you take a snapshot first")])
        self.agent.handle({"command": "vm-snapshot-create", "uuid": WEB, "name": "s2", "description": "",
                           "memory": None, "quiesce": None})
        refused = self.agent.handle({"command": "vm-snapshot-revert", "uuid": WEB, "name": "s1",
                                     "context": {"expect": reply["digest"]}})
        self.assertEqual((refused["changed"], refused["error"]), (True, "What this changes is different now. Review it again."))
        self.assertIn(("keep", "Snapshot s2"), self.changes(self.preview("vm-snapshot-revert", uuid=WEB, name="s1")))

    def test_deleting_a_volume(self):
        reply = self.preview("volume-delete", pool="default", name="spare.qcow2")
        self.assertEqual(self.changes(reply), [("delete", "Volume spare.qcow2 in pool default: /images/spare.qcow2")])
        self.assertIn("used by web", self.preview("volume-delete", pool="default", name="web.qcow2")["blockers"][0])

    def test_docker_clean_ups(self):
        containers = [
            {"Id": "c1", "Names": ["/web-db-1"], "Image": "postgres:16", "ImageID": "sha256:" + "a" * 64, "State": "exited",
             "Labels": {"com.docker.compose.project": "web"}, "Status": "Exited (0) 2 minutes ago"},
            {"Id": "c2", "Names": ["/old"], "Image": "busybox", "ImageID": "sha256:" + "b" * 64, "State": "created", "Labels": {}},
            {"Id": "c3", "Names": ["/app"], "Image": "nginx", "ImageID": "sha256:" + "c" * 64, "State": "running", "Labels": {}},
        ]
        images = [{"Id": "sha256:" + "b" * 64, "Size": 5 * 1024 ** 2}, {"Id": "sha256:" + "d" * 64, "Size": 3 * 1024 ** 2}]

        def request(method, path, query=None, **_):
            return {"/containers/json": containers, "/images/json": images}[path]

        with mock.patch.object(self.agent.docker, "request", request):
            reply = self.preview("docker-prune", what="containers")
            self.assertEqual(self.changes(reply), [
                ("delete", "Container old (busybox)"), ("delete", "Container web-db-1 (postgres:16)"),
                ("keep", "Running and paused containers, images and volumes")])
            self.assertEqual(reply["impact"]["warnings"], ["Stack web loses stopped containers. Starting a stack makes them again."])
            containers[0]["Status"] = "Exited (0) 3 minutes ago"  # Time passing changes nothing that matters.
            self.assertEqual(self.preview("docker-prune", what="containers")["digest"], reply["digest"])
            reply = self.preview("docker-prune", what="images")
            self.assertEqual(self.changes(reply)[0], ("delete", "Unnamed image dddddddddddd"))  # b is a container's.
            self.assertEqual(reply["impact"]["warnings"], ["About 3 MiB is freed."])
            self.assertIn("Choose what to clean up", self.preview("docker-prune", what="volumes")["blockers"][0])

        def unavailable(*_, **__):
            raise DockerError("Docker isn't running.")

        with mock.patch.object(self.agent.docker, "request", unavailable):
            self.assertEqual(self.preview("docker-prune", what="images")["blockers"], ["Docker isn't running."])

    def test_removing_a_stack(self):
        stack = self.root / "stacks" / "web"
        stack.mkdir(parents=True)
        (stack / "compose.yaml").write_text("services: {}\n")
        (stack / "data").mkdir()
        self.agent.stacks.directory = self.root / "stacks"

        def request(method, path, query=None, **_):
            assert "com.docker.compose.project=web" in query["filters"]
            mounts = [{"Type": "bind", "Source": str(stack / "data"), "Destination": "/data"},
                      {"Type": "bind", "Source": "/srv/media", "Destination": "/media"},
                      {"Type": "volume", "Name": "web_db", "Source": "/var/lib/docker/volumes/web_db/_data"}]
            return {"/containers/json": [{"Id": "c1", "Names": ["/web-app-1"], "Mounts": mounts}],
                    "/volumes": {"Volumes": [{"Name": "web_db"}]}}[path]

        with mock.patch.object(self.agent.docker, "request", request), \
                mock.patch.object(self.agent.stacks, "need_compose", lambda: None):
            kept = self.preview("docker-stack-remove", name="web", volumes=False, files=False)
            gone = self.preview("docker-stack-remove", name="web", volumes=True, files=True)
            self.assertEqual(self.preview("docker-stack-remove", name="nope", volumes=False, files=False)["blockers"],
                             ["KVM Edge has no stack named nope."])
        # By default only containers and networks go: data is kept.
        self.assertEqual(self.changes(kept), [
            ("delete", "Container web-app-1"), ("delete", "Its networks"),
            ("keep", f"Its compose file, .env and directory (compose.yaml, data), set aside in {stack.parent / '.removed'}, "
                     "to restore or delete later"),
            ("keep", "Data bind-mounted from ./data, in its directory"),
            ("keep", "Data bind-mounted from /srv/media: KVM Edge never deletes files outside the stack's directory"),
            ("keep", "Volume web_db")])
        self.assertEqual(kept["impact"]["warnings"], [])
        self.assertEqual(self.changes(gone), [
            ("delete", "Container web-app-1"), ("delete", "Its networks"),
            ("delete", f"Its directory {stack}, with compose.yaml, data"),
            ("delete", "Data bind-mounted from ./data, in its directory"),
            ("keep", "Data bind-mounted from /srv/media: KVM Edge never deletes files outside the stack's directory"),
            ("delete", "Volume web_db")])
        self.assertIn("can't be got back", gone["impact"]["warnings"][0])
        self.assertNotEqual(kept["digest"], gone["digest"])

    def test_deleting_what_was_kept_of_a_stack(self):
        kept = self.root / "stacks" / ".removed" / "web.20261227T101500Z"
        (kept / "data").mkdir(parents=True)
        (kept / "compose.yaml").write_text("services: {}\n")
        self.agent.stacks.directory = self.root / "stacks"
        found = self.preview("docker-stack-delete-kept", id="web.20261227T101500Z")
        self.assertEqual(self.changes(found), [("delete", f"{kept}, with compose.yaml, data")])
        for bad in ("../x", "web", "web.20261227T101500Z/..", 5):
            with self.subTest(bad=bad):
                self.assertTrue(self.preview("docker-stack-delete-kept", id=bad)["blockers"])

    def test_bad_requests(self):
        for request in ({"action": "vm-power", "arguments": {"uuid": WEB, "action": "start"}},
                        {"action": "vm-delete", "arguments": {"uuid": WEB}},
                        {"action": "vm-delete", "arguments": []}):
            with self.subTest(request=request):
                self.assertFalse(self.agent.handle({"command": "preview", **request})["ok"])
        reply = self.agent.handle({"command": "vm-power", "uuid": WEB, "action": "start", "context": {"expect": "x"}})
        self.assertEqual(reply["error"], "Only a previewed change can expect a preview.")
        self.assertEqual(self.libvirt.domains[WEB]["state"], "shut off")


class HostPowerTests(unittest.TestCase):
    """Restarting or shutting down the host: what stops, what comes back, and what holds it back."""
    changes = AgentPreviewTests.changes

    def preview(self, _, power, hostname):
        reply = self.agent.handle({"command": "preview", "action": "host-power",
                                   "arguments": {"action": power, "hostname": hostname}})
        self.assertTrue(reply["ok"], reply)
        return reply

    def setUp(self):
        AgentPreviewTests.setUp(self)
        from kvmedge.docker import Docker
        from kvmedge.hardware import Tree
        self.switched = []
        self.agent.power_switch = self.switched.append
        self.agent.docker = Docker(self.root / "no-docker.sock", log=lambda _: None)
        self.guests = {"libvirt-guests": True}
        self.agent.unit_enabled = lambda unit: self.guests.get(unit, False)
        (self.root / "host" / "etc" / "default").mkdir(parents=True)
        self.agent.host_tree = Tree(self.root / "host")
        self.name = socket.gethostname()
        self.libvirt.add("db", "22222222-2222-3333-4444-555555555555", state="running", autostart=True)
        self.libvirt.add("lab", "33333333-2222-3333-4444-555555555555", state="running")

    def test_what_a_restart_stops_and_brings_back(self):
        reply = self.preview("host-power", power="reboot", hostname=self.name)
        self.assertEqual(reply["impact"]["title"], f"Restart {self.name}")
        changes = self.changes(reply)
        self.assertIn("restarts. KVM Edge, its web UI and SSH are unavailable until it's back", changes[0][1])
        # libvirt-guests' own defaults: suspended to disk, and resumed.
        self.assertIn(("change", "VM db is saved to disk with its memory, and carries on where it was when the host is back"),
                      changes)
        self.assertNotIn("VM web", " ".join(text for _, text in changes))  # Shut off already.
        self.assertEqual(reply["impact"]["warnings"], [])
        # Configured to shut VMs down, and start only those set to start with the host.
        (self.root / "host" / "etc" / "default" / "libvirt-guests").write_text("ON_SHUTDOWN=shutdown\nON_BOOT=ignore\n")
        changes = self.changes(self.preview("host-power", power="poweroff", hostname=self.name))
        self.assertIn(("change", "VM db is shut down from inside, as with its power button, and started again when the "
                                 "host is next started"), changes)
        self.assertIn(("change", "VM lab is shut down from inside, as with its power button, and stays off"), changes)
        self.assertIn("unavailable until it's powered on again", changes[0][1])

    def test_without_libvirt_guests_vms_lose_power(self):
        self.guests["libvirt-guests"] = False
        reply = self.preview("host-power", power="reboot", hostname=self.name)
        self.assertIn(("change", "VM lab is stopped without shutting down, like pulling its plug, and stays off"),
                      self.changes(reply))
        self.assertIn("as it starts with the host", " ".join(text for _, text in self.changes(reply)))
        self.assertIn("sudo systemctl enable --now libvirt-guests", reply["impact"]["warnings"][0])

    def test_what_holds_it_back(self):
        for arguments, message in (({"power": "halt", "hostname": self.name}, "restarted (reboot) or shut down"),
                                   ({"power": "reboot", "hostname": "other"}, f"Type this host's name, {self.name}")):
            with self.subTest(arguments=arguments):
                reply = self.preview("host-power", **arguments)
                self.assertIsNone(reply["digest"])
                self.assertIn(message, reply["blockers"][0])
        from kvmedge.tasks import Task
        task = Task("Backing up web", {"vm:x": "exclusive"}, {"type": "vm", "id": "x", "name": "web"})
        self.agent.tasks.add(task)
        self.assertIn("Wait for Backing up web to finish", self.preview("host-power", power="reboot",
                                                                       hostname=self.name)["blockers"][0])
        refused = self.agent.handle({"command": "host-power", "action": "reboot", "hostname": self.name})
        self.assertFalse(refused["ok"])
        self.assertEqual(self.switched, [])

    def test_it_happens_as_reviewed(self):
        reply = self.preview("host-power", power="reboot", hostname=self.name)
        done = self.agent.handle({"command": "host-power", "action": "reboot", "hostname": self.name,
                                  "context": {"expect": reply["digest"]}})
        self.assertTrue(done["ok"], done)
        self.assertEqual(self.switched, ["reboot"])
        self.assertIn("restarts in a few seconds", done["message"])
        # A VM started since the review: it's reviewed again.
        self.libvirt.domains[WEB]["state"] = "running"
        changed = self.agent.handle({"command": "host-power", "action": "reboot", "hostname": self.name,
                                     "context": {"expect": reply["digest"]}})
        self.assertEqual((changed["ok"], changed.get("changed")), (False, True))
        self.assertEqual(self.switched, ["reboot"])


class EndpointTests(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        root = Path(handle.name)
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", WEB, disks=[("vda", "/images/web.qcow2", "disk", "qcow2")])
        self.libvirt.add_volume("/images/web.qcow2")
        self.libvirt.add_volume("/images/spare.qcow2")
        machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 4, "memoryMiB": 8192}, log=lambda _: None)
        self.agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), root / "ui", root / "agent" / "state.json", 60,
                           machines=machines, storage=Storage(self.libvirt.run, root / "uploads", log=lambda _: None),
                           tasks=Tasks(log=lambda _: None))
        self.agent_server = AgentServer(root / "agent.sock", self.agent, grp.getgrgid(os.getgid()).gr_name)
        threading.Thread(target=self.agent_server.serve_forever, daemon=True).start()
        self.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        app.setup(self.server, root / "ui", root / "agent.sock")
        self.server.vms = vms.Reader(self.libvirt.read)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        quiet = mock.patch.object(app.Handler, "log_message")
        quiet.start()
        self.addCleanup(quiet.stop)
        self.addCleanup(self.stop)

    def stop(self):
        self.agent.stop()
        self.agent_server.shutdown()
        self.agent_server.server_close()
        self.server.shutdown()
        self.server.server_close()

    def call(self, method, path, body=None):
        port = self.server.server_port
        connection = HTTPConnection("127.0.0.1", port, timeout=5)
        headers = {"Host": f"127.0.0.1:{port}", "Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"}
        connection.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=headers)
        response = connection.getresponse()
        answer = json.loads(response.read())
        self.request_id = response.getheader("X-Request-Id")
        connection.close()
        return response.status, answer

    def test_a_volume_is_deleted_only_as_reviewed(self):
        path = "/api/storage/volumes/delete"
        body = {"pool": "default", "name": "spare.qcow2"}
        status, answer = self.call("POST", path, body)
        self.assertEqual((status, answer["review"]), (428, True))
        self.assertEqual(answer["requestId"], self.request_id)
        status, review = self.call("POST", "/api/preview", {"path": path, "payload": body})
        self.assertEqual((status, review["blockers"], review["seconds"]), (200, [], reviews.SECONDS))
        status, answer = self.call("POST", path, {**body, "confirm": review["confirm"]})
        self.assertEqual(status, 200, answer)
        self.assertNotIn("/images/spare.qcow2", self.libvirt.volumes)
        status, answer = self.call("POST", path, {**body, "confirm": review["confirm"]})  # Once only.
        self.assertEqual((status, answer["review"]), (409, True))
        events = [event for event in self.server.audit.search() if event["action"] == "volume.delete"]
        self.assertEqual([event["details"].get("reviewed") for event in events], [None, True, None])

    def test_a_change_since_the_review_is_refused_with_the_reason(self):
        path = f"/api/vms/{WEB}/delete"
        status, review = self.call("POST", "/api/preview", {"path": path, "payload": {"disks": ["vda"]}})
        self.agent.handle({"command": "vm-power", "uuid": WEB, "action": "start"})
        status, answer = self.call("POST", path, {"disks": ["vda"], "confirm": review["confirm"]})
        self.assertEqual((status, answer["review"]), (409, True))
        self.assertIn("Shut down web", answer["error"])
        status, review = self.call("POST", "/api/preview", {"path": path, "payload": {"disks": ["vda"]}})
        self.assertEqual((status, review["confirm"]), (200, None))
        self.assertIn("Shut down web", review["blockers"][0])

    def test_the_host_restarts_only_as_reviewed(self):
        switched = []
        self.agent.power_switch = switched.append
        self.agent.unit_enabled = lambda unit: True
        body = {"action": "reboot", "hostname": socket.gethostname()}
        status, answer = self.call("POST", "/api/host/power", body)
        self.assertEqual((status, answer["review"]), (428, True))
        status, review = self.call("POST", "/api/preview", {"path": "/api/host/power", "payload": body})
        self.assertEqual((status, review["blockers"]), (200, []))
        status, answer = self.call("POST", "/api/host/power", {**body, "confirm": review["confirm"]})
        self.assertEqual(status, 200, answer)
        self.assertEqual(switched, ["reboot"])
        [event] = [event for event in self.server.audit.search()
                   if event["action"] == "host.power" and event["details"].get("reviewed")]
        self.assertEqual(event["details"]["action"], "reboot")

    def test_previews_are_checked(self):
        for body, message in (({"path": "/api/vms/x/delete"}, "Send a JSON object with: path, payload."),
                              ({"path": "/api/docker/pull", "payload": {"reference": "x"}}, "That change has no preview."),
                              ({"path": f"/api/vms/{WEB}/delete", "payload": {"disks": "vda"}}, "disks must be a list."),
                              ({"path": f"/api/vms/{WEB}/delete", "payload": {"disks": [], "extra": 1}},
                               "Send a JSON object with: disks.")):
            with self.subTest(body=body):
                status, answer = self.call("POST", "/api/preview", body)
                self.assertEqual((status, answer["error"]), (422, message))
        status, answer = self.call("POST", "/api/storage/volumes", {"pool": "default", "name": "x", "sizeGiB": "4"})
        self.assertEqual((status, answer["field"], answer["error"]), (422, "sizeGiB", "sizeGiB must be a whole number."))
        self.assertEqual(self.call("POST", "/api/preview", [])[0], 422)


if __name__ == "__main__":
    unittest.main()
