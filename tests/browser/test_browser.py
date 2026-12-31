"""The UI in a real browser, against the real UI server and agent, with libvirt faked.

These need Playwright and its Chromium, which KVM Edge itself never uses; without them
they're skipped, unless KVM_EDGE_BROWSER_TESTS=required, as in CI, which installs both:

    pip install playwright && python3 -m playwright install --with-deps chromium
    KVM_EDGE_BROWSER_TESTS=required python3 -m unittest tests.browser.test_browser
"""

import grp
import json
import hashlib
import os
import re
import socket
import struct
import sys
from pathlib import Path
import tempfile
import threading
import time
import unittest
import unittest.mock
import urllib.error
import urllib.request
from xml.etree import ElementTree as ET
from unittest import mock

import app
from kvmedge import auth, model, storage, vms, volumes
from kvmedge.agent import Agent, AgentServer
from kvmedge.applier import Applier
from kvmedge.console import Consoles
from kvmedge.docker import Docker
from kvmedge.machines import Machines
from kvmedge.snapshots import Snapshots
from kvmedge.tasks import Tasks
from kvmedge.volumes import Storage
from tests.fakes import FakeHost, FakeLibvirt
from tests.test_model import example_config

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None


WEB = "11111111-2222-3333-4444-555555555555"
PAGES = ("overview", "guests", "storage", "backups", "containers", "tasks", "forwards", "routes", "dns", "network",
         "firewall", "access", "host", "audit", "deploy")
REQUIRED = os.environ.get("KVM_EDGE_BROWSER_TESTS") == "required"
NO_HOST = {"available": False, "interfaces": [], "listening": [], "libvirt": {"networks": [], "domains": []}}


class FakeVnc:
    """Just enough of an RFB 3.8 server for noVNC: a small black screen, with the key presses and
    clipboard text it receives recorded, and clipboard text it can send."""

    def __init__(self, path):
        self.keys, self.cut, self.clients = [], [], []
        self.server = socket.socket(socket.AF_UNIX)
        self.server.bind(str(path))
        self.server.listen(4)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            self.clients.append(client)
            threading.Thread(target=self.serve, args=(client,), daemon=True).start()

    @staticmethod
    def read(client, size):
        data = b""
        while len(data) < size:
            chunk = client.recv(size - len(data))
            if not chunk:
                raise ConnectionError
            data += chunk
        return data

    def serve(self, client):
        width, height = 64, 48
        try:
            client.sendall(b"RFB 003.008\n")
            self.read(client, 12)
            client.sendall(b"\x01\x01")  # One security type: none.
            self.read(client, 1)
            client.sendall(struct.pack(">I", 0))
            self.read(client, 1)  # ClientInit
            pixel = struct.pack(">BBBBHHHBBB3x", 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)
            client.sendall(struct.pack(">HH", width, height) + pixel + struct.pack(">I", 3) + b"web")
            while True:
                kind = self.read(client, 1)[0]
                if kind == 0:
                    self.read(client, 19)
                elif kind == 2:
                    count = struct.unpack(">xH", self.read(client, 3))[0]
                    self.read(client, 4 * count)
                elif kind == 3:
                    incremental = self.read(client, 9)[0]
                    if not incremental:
                        client.sendall(struct.pack(">BxH", 0, 1) + struct.pack(">HHHHi", 0, 0, width, height, 0)
                                       + bytes(width * height * 4))
                elif kind == 4:
                    down, key = struct.unpack(">B2xI", self.read(client, 7))
                    self.keys.append((key, bool(down)))
                elif kind == 5:
                    self.read(client, 5)
                elif kind == 6:
                    length = struct.unpack(">3xI", self.read(client, 7))[0]
                    self.cut.append(self.read(client, length).decode("latin-1"))
                else:
                    return
        except (ConnectionError, OSError):
            return

    def send_cut_text(self, text):
        data = text.encode("latin-1")
        for client in self.clients:
            try:
                client.sendall(struct.pack(">B3xI", 3, len(data)) + data)
            except OSError:
                pass

    def close(self):
        self.server.close()
        for client in self.clients:
            client.close()


@unittest.skipUnless(sync_playwright or REQUIRED, "needs Playwright: pip install playwright")
class BrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sync_playwright is None:
            raise RuntimeError("KVM_EDGE_BROWSER_TESTS=required, but Playwright isn't installed.")
        cls.handle = tempfile.TemporaryDirectory()
        # For the whole class: requests a closed page left running can still log after a test.
        cls.quiet = mock.patch.object(app.Handler, "log_message")
        cls.quiet.start()
        cls.playwright = sync_playwright().start()
        try:
            cls.browser = cls.playwright.chromium.launch()
        except Exception as error:  # No Chromium downloaded for Playwright.
            cls.playwright.stop()
            cls.handle.cleanup()
            cls.quiet.stop()
            if REQUIRED:
                raise
            raise unittest.SkipTest(f"Playwright has no Chromium: {error}") from None

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.playwright.stop()
        cls.handle.cleanup()
        cls.quiet.stop()

    def setUp(self):
        root = Path(tempfile.mkdtemp(dir=self.handle.name))
        self.libvirt = FakeLibvirt()
        self.libvirt.add("web", WEB, disks=[("vda", "/images/web.qcow2", "disk", "qcow2"),
                                            ("vdb", "/images/data.qcow2", "disk", "qcow2")])
        self.libvirt.add_volume("/images/web.qcow2")
        self.libvirt.add_volume("/images/data.qcow2")
        self.root = root
        machines = Machines(self.libvirt.run, capacity=lambda: {"cpus": 4, "memoryMiB": 8192}, log=lambda _: None)
        self.agent = Agent(Applier(FakeHost(), "/nft", "/caddy"), root / "ui", root / "agent" / "state.json", 60,
                           machines=machines, storage=Storage(self.libvirt.run, root / "uploads", log=lambda _: None),
                           tasks=Tasks(log=lambda _: None), docker=Docker(root / "no-docker.sock", log=lambda _: None))
        self.agent.snapshots = Snapshots(machines, memory_dir=root / "memory", log=lambda _: None)
        self.addCleanup(self.agent.stop)
        agent_server = AgentServer(root / "agent.sock", self.agent, grp.getgrgid(os.getgid()).gr_name)
        threading.Thread(target=agent_server.serve_forever, daemon=True).start()
        self.addCleanup(agent_server.server_close)
        self.addCleanup(agent_server.shutdown)
        patch = mock.patch("kvmedge.discovery.host_facts", return_value=NO_HOST)
        patch.start()
        self.addCleanup(patch.stop)
        server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        report = server.handle_error
        # Closing the page cuts off the requests it was polling with; anything else is still reported.
        server.handle_error = lambda request, address: None if isinstance(
            sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)) else report(request, address)
        app.setup(server, root / "ui", root / "agent.sock")
        server.store.update({"revision": 0, "config": example_config()})
        server.vms = vms.Reader(self.libvirt.read)
        server.storage = storage.Reader(server.vms, self.libvirt.read)
        self.ui = server
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = f"http://127.0.0.1:{server.server_port}"
        # The page's Content-Security-Policy would block Playwright's own scripts for waiting.
        context = self.browser.new_context(viewport={"width": 1280, "height": 900}, bypass_csp=True)
        self.addCleanup(context.close)
        self.page = context.new_page()
        self.page.set_default_timeout(10000)
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("console", lambda message: message.type == "error" and self.errors.append(message.text))

    def text(self, selector):
        return " ".join(self.page.inner_text(selector).split())

    def wait_for_text(self, selector, text):
        self.page.wait_for_function("([selector, text]) => document.querySelector(selector)?.innerText.includes(text)",
                                    arg=[selector, text])

    def snapshot(self, name):
        reply = self.agent.handle({"command": "vm-snapshot-create", "uuid": WEB, "name": name, "description": "",
                                   "memory": None, "quiesce": None})
        self.assertTrue(reply["ok"], reply)

    def sign_in_page(self, page, username, password, secret, clock):
        page.fill("#f-signin-username", username)
        page.fill("#f-signin-password", password)
        page.click('#sign-in-form [type="submit"]')
        page.wait_for_selector('#sign-in-form[data-stage="code"]')
        clock[0] += 30
        page.fill("#f-signin-code", auth.totp_code(secret, int(clock[0] // 30)))
        page.click('#sign-in-form [type="submit"]')
        page.wait_for_selector("body:not(.signed-out) #view:not([aria-busy])")

    def test_an_invited_viewer_is_refused_until_made_an_operator(self):
        clock = [1_000_000.0]
        self.ui.accounts.clock = lambda: clock[0]
        owner_secret = auth.new_secret()
        self.ui.accounts.create("admin", "correct horse battery", owner_secret, auth.totp_code(owner_secret, int(clock[0] // 30)))
        self.page.goto(f"{self.base}/#access")
        self.sign_in_page(self.page, "admin", "correct horse battery", owner_secret, clock)
        self.page.wait_for_selector("table.people")
        self.assertIn("Owner", self.text("#sidebar-foot"))
        self.page.click('[data-action="user-invite"]')
        self.page.fill("#f-invite-username", "vera")
        self.page.select_option("#f-invite-role", "viewer")
        self.page.click("#dialog-submit")
        link = self.page.wait_for_selector(".invite-link").inner_text()
        self.assertIn("#invite=", link)
        self.page.click("#dialog-submit")
        self.wait_for_text("table.people", "Invited")

        # vera, in a browser of her own.
        context = self.browser.new_context(viewport={"width": 1280, "height": 900}, bypass_csp=True)
        self.addCleanup(context.close)
        vera = context.new_page()
        vera.set_default_timeout(10000)
        vera.on("pageerror", lambda error: self.errors.append(str(error)))
        vera.goto(link.strip())
        vera.wait_for_selector("#invite-form")
        self.assertIn("as vera, a Viewer", " ".join(vera.inner_text("#invite-form").split()))
        vera.fill("#f-invite-password", "another long password")
        vera.fill("#f-invite-confirm", "another long password")
        vera.click('#invite-form [type="submit"]')
        secret = vera.wait_for_selector(".totp-setup .secret").inner_text().replace(" ", "")
        clock[0] += 30
        vera.fill("#f-totp-code", auth.totp_code(secret, int(clock[0] // 30)))
        vera.click("#dialog-submit")
        vera.wait_for_selector(".recovery-codes")
        vera.click("#dialog-submit")
        vera.wait_for_selector("#role-note:not([hidden])")
        self.assertIn("You're a Viewer", " ".join(vera.inner_text("#role-note").split()))
        self.assertTrue(vera.is_hidden('nav a[data-page="audit"]'))
        self.assertIn("vera", vera.inner_text("#sidebar-foot"))
        self.assertNotIn("#invite=", vera.url)
        vera.goto(f"{self.base}/#guests")
        vera.click(f'[data-action="vm-power"][data-uuid="{WEB}"][data-power="start"]')
        vera.wait_for_function("() => document.querySelector('#notice')?.innerText.includes(\"Viewer, which can't do that\")")
        self.assertEqual(self.libvirt.domains[WEB]["state"], "shut off")

        # The owner makes her an operator: she signs in again, and can start it.
        self.page.reload()
        self.page.wait_for_selector('tr[data-user="vera"]')
        self.page.click('tr[data-user="vera"] [data-action="user-role"]')
        self.page.select_option("#f-user-role", "operator")
        self.page.click("#dialog-submit")
        self.wait_for_text('tr[data-user="vera"]', "Operator")
        vera.reload()
        vera.wait_for_selector("#sign-in-form")
        self.sign_in_page(vera, "vera", "another long password", secret, clock)
        self.assertIn("You're an Operator", " ".join(vera.inner_text("#role-note").split()))
        vera.goto(f"{self.base}/#guests")
        vera.click(f'[data-action="vm-power"][data-uuid="{WEB}"][data-power="start"]')
        vera.wait_for_function("() => document.querySelector('#notice')?.innerText.includes('Started web')")
        self.assertEqual(self.errors, [])

    def api(self, token, path):
        request = urllib.request.Request(f"{self.base}{path}", headers={"Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            with error:
                return error.code, json.loads(error.read())

    def test_a_token_limited_to_one_vm_rotated_and_revoked(self):
        self.libvirt.add("db", "99999999-2222-3333-4444-555555555555")
        clock = [1_000_000.0]
        self.ui.accounts.clock = lambda: clock[0]
        secret = auth.new_secret()
        self.ui.accounts.create("admin", "correct horse battery", secret, auth.totp_code(secret, int(clock[0] // 30)))
        self.page.goto(f"{self.base}/#access")
        self.sign_in_page(self.page, "admin", "correct horse battery", secret, clock)
        self.wait_for_text("#api-tokens", "No tokens yet")
        self.page.click('[data-action="token-create"]')
        self.page.fill("#f-token-name", "web-bot")
        self.page.select_option("#f-token-role", "operator")
        self.page.click(".nested-options summary")
        self.page.check(f'[name="scope-vms"][value="{WEB}"]')
        self.page.click("#dialog-submit")
        token = self.page.wait_for_selector(".invite-link").inner_text().strip()
        self.page.click("#dialog-submit")
        self.wait_for_text('tr[data-token="web-bot"]', "Only 1 VM")
        status, body = self.api(token, "/api/vms")
        self.assertEqual((status, [vm["name"] for vm in body["vms"]]), (200, ["web"]))
        self.assertEqual(self.api(token, "/api/status")[0], 403)
        self.page.click('tr[data-token="web-bot"] [data-action="token-rotate"]')
        self.page.select_option("#f-rotate-graceMinutes", "0")
        self.page.click("#dialog-submit")
        rotated = self.page.wait_for_selector(".invite-link").inner_text().strip()
        self.page.click("#dialog-submit")
        self.assertEqual(self.api(token, "/api/vms")[0], 401)
        self.assertEqual(self.api(rotated, "/api/vms")[0], 200)
        self.wait_for_text('tr[data-token="web-bot"]', "local")  # Last used.
        self.page.click('tr[data-token="web-bot"] [data-action="token-revoke"]')
        self.page.click("#dialog-submit")
        self.wait_for_text("#api-tokens", "No tokens yet")
        self.assertEqual(self.api(rotated, "/api/vms")[0], 401)
        self.assertEqual(self.errors, [])

    def test_linking_a_provider_then_signing_in_with_it_and_the_code(self):
        from tests.fakeoidc import Provider
        provider = Provider().start()
        self.addCleanup(provider.stop)
        provider.person = {"sub": "owner-1", "email": "admin@example.com"}
        clock = [time.time()]
        self.ui.accounts.clock = lambda: clock[0]
        secret = auth.new_secret()
        self.ui.accounts.create("admin", "correct horse battery", secret, auth.totp_code(secret, int(clock[0] // 30)))
        self.page.goto(f"{self.base}/#access")
        self.sign_in_page(self.page, "admin", "correct horse battery", secret, clock)
        self.wait_for_text("#oidc", "Set up")
        self.page.click('[data-action="oidc-settings"]')
        self.assertIn("/api/oidc/callback", self.text("#editor"))
        self.page.fill("#f-oidc-issuer", provider.issuer)
        self.page.fill("#f-oidc-clientId", "kvm-edge")
        self.page.fill("#f-oidc-clientSecret", "shh")
        self.page.fill("#f-oidc-label", "Authentik")
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", "KVM Edge can reach Authentik")
        self.page.reload()
        self.page.click('[data-action="oidc-link"]')
        self.wait_for_text("#notice", "Your account is linked")
        self.assertNotIn("oidc=", self.page.url)
        self.wait_for_text("#view", "linked to admin@example.com")
        self.page.click('#sidebar-foot [data-action="sign-out"]')
        self.page.wait_for_selector('[data-action="oidc-signin"]')
        self.page.click('[data-action="oidc-signin"]')
        self.page.wait_for_selector('#sign-in-form[data-stage="code"]')
        self.wait_for_text("#notice", "Signed in with your provider")
        clock[0] += 30
        self.page.fill("#f-signin-code", auth.totp_code(secret, int(clock[0] // 30)))
        self.page.click('#sign-in-form [type="submit"]')
        self.page.wait_for_selector("body:not(.signed-out) #view:not([aria-busy])")
        self.assertIn("admin", self.text("#sidebar-foot"))
        # Someone the provider knows, but no account is linked to: refused.
        self.page.click('#sidebar-foot [data-action="sign-out"]')
        provider.person = {"sub": "stranger", "email": "eve@example.com"}
        self.page.click('[data-action="oidc-signin"]')
        self.wait_for_text("#notice", "No KVM Edge account is linked")
        self.page.wait_for_selector('#sign-in-form[data-stage="password"]')
        self.assertEqual(self.errors, [])

    def test_every_page_opens_without_errors(self):
        self.page.goto(f"{self.base}/#overview")
        for name in PAGES:
            with self.subTest(page=name):
                self.page.click(f'nav a[data-page="{name}"]')
                self.page.wait_for_selector(f'nav a[data-page="{name}"][aria-current="page"]')
                self.page.wait_for_selector("#view:not([aria-busy])")
                self.assertTrue(self.text("#view"))
        self.assertEqual(self.errors, [])

    def test_a_revert_reviewed_before_a_new_snapshot_is_reviewed_again(self):
        self.snapshot("s1")
        self.page.goto(f"{self.base}/#guests/{WEB}/snapshots")
        self.page.click('[data-action="snapshot-revert"]')
        self.page.wait_for_selector("[data-impact] .impact-group")
        self.assertIn("go back to snapshot s1", self.text("[data-impact]"))
        self.snapshot("s2")  # Meanwhile, somewhere else.
        self.page.click("#dialog-submit")
        self.wait_for_text("#dialog-error", "different now")
        self.wait_for_text("[data-impact]", "s2")
        self.assertIn("Reference", self.text("#dialog-error"))
        self.page.click("#dialog-submit")
        self.page.wait_for_selector("#editor", state="hidden")
        self.wait_for_text("#notice", "Reverted web to s1")
        # The one error is the refused revert's 409, which the dialog showed.
        self.assertEqual([error for error in self.errors if "409" not in error], [])

    def test_deleting_a_vm_shows_which_disks_go(self):
        self.page.goto(f"{self.base}/#guests/{WEB}")
        self.page.click('[data-action="vm-delete"]')
        self.page.wait_for_selector("[data-impact] .impact-group")
        self.assertNotIn("Disk vda", self.text("[data-impact] .impact-group:first-of-type"))
        self.page.check('input[name="disk"][value="vda"]')
        self.wait_for_text("[data-impact] .impact-group:first-of-type", "Disk vda: /images/web.qcow2")
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", "Deleted web and 1 disk")
        self.assertNotIn(WEB, self.libvirt.domains)
        self.assertNotIn("/images/web.qcow2", self.libvirt.volumes)
        self.assertIn("/images/data.qcow2", self.libvirt.volumes)
        self.assertEqual(self.errors, [])

    def test_the_snapshot_tree_disks_only_and_a_merge_as_a_task(self):
        for key in ("xml", "live"):  # UEFI: external snapshots, kept in files of their own.
            self.libvirt.domains[WEB][key] = self.libvirt.domains[WEB][key].replace("<os>", "<os firmware='efi'>")
        self.libvirt.domains[WEB]["state"] = "running"
        self.page.goto(f"{self.base}/#guests/{WEB}/snapshots")
        # Disks only: freezing the guest is offered, but its agent isn't answering.
        self.page.click('[data-action="snapshot-create"]')
        self.assertTrue(self.page.locator('[data-field="quiesce"]').is_hidden())
        self.page.select_option("#f-snap-snapshotKeeps", "disks")
        self.assertTrue(self.page.locator('[data-field="quiesce"]').is_visible())
        self.assertIn("isn't answering now", self.text('[data-field="quiesce"]'))
        self.page.fill('#dialog-fields [name="snapshot"]', "base")
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", "Took snapshot base of web, disks only.")
        self.assertIn("--disk-only", next(words for words in reversed(self.libvirt.commands) if words[0] == "snapshot-create-as"))
        self.page.click('[data-action="snapshot-create"]')
        self.page.fill('#dialog-fields [name="snapshot"]', "next")
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", "Took snapshot next of web, with its memory.")
        # The tree, and the files the disks are built on.
        self.wait_for_text('[data-snapshot="base"]', "1 snapshot follows from it")
        self.assertIn("↳", self.text('[data-snapshot="next"]'))
        self.assertIn("vda: web.next → web.base → web.qcow2", self.text(".snapshot-chains"))
        # Deleting base merges its files: a task, with the row marked until it's done.
        hold = threading.Event()
        self.libvirt.before["snapshot-delete"] = lambda: hold.wait(10)
        self.page.click('[data-snapshot="base"] [data-action="snapshot-delete"]')
        self.assertIn("The snapshot that follows from it stays.", self.text("#dialog-fields"))
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", "Deleting snapshot base of web.")
        self.wait_for_text('[data-snapshot="base"]', "Merging")
        self.assertEqual(self.agent.tasks.active[0].kind, "snapshot-delete")
        hold.set()
        self.wait_for_text("#notice", "Deleted snapshot base of web.")
        self.page.wait_for_selector('[data-snapshot="base"]', state="detached")
        self.assertEqual(self.errors, [])

    def test_the_audit_log_shows_what_was_done(self):
        self.page.goto(f"{self.base}/#guests/{WEB}/snapshots")
        self.page.click('[data-action="snapshot-create"]')
        self.page.fill('#dialog-fields [name="snapshot"]', "before-upgrade")
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", "before-upgrade")
        self.page.click('nav a[data-page="audit"]')
        self.wait_for_text("#view", "vm.snapshot-create")
        row = self.text("#view tbody tr:first-child")
        self.assertIn("before-upgrade", row)
        self.assertIn("Done", row)
        self.assertEqual(self.errors, [])

    def test_the_hosts_hardware_and_what_uses_it(self):
        from kvmedge import hardware
        from tests import fakehardware
        root = fakehardware.build(self.root / "hardware")
        self.agent.hardware = lambda: hardware.gather(hardware.Tree(root), lambda: fakehardware.DEFINITIONS)
        self.page.goto(f"{self.base}/#host")
        self.page.click('.vm-tabs a[href="#host/hardware"]')
        self.wait_for_text("#view", "Network interfaces")
        self.assertEqual(self.text("#breadcrumb"), "Host / Hardware")
        self.assertIn("the root filesystem, mounted at /", self.text('[data-disk="sda"]'))
        self.assertIn("/dev/disk/by-id/ata-WDC_WD40EFRX_WD-WCC7K0", self.text('[data-disk="sdb"]'))
        self.assertIn("Free", self.text('[data-disk="sdb"]'))
        self.assertIn("VM db", self.text('[data-disk="nvme0n1"]'))
        self.assertIn("carries the default route", self.text('[data-nic="br0"]'))
        self.assertIn("GeForce RTX 3070", self.text('[data-pci="0000:02:00.0"]'))
        self.assertIn("Shares its IOMMU group with 0000:01:00.0", self.text('[data-pci="0000:01:00.1"]'))
        self.assertIn("VM home", self.text('[data-usb="1-4"]'))
        self.assertIn("9 device groups", self.text("#view"))
        # Read again on request: with libvirt not answering, nothing is called free.
        def failing():
            raise RuntimeError("libvirt isn't answering")
        self.agent.hardware = lambda: hardware.gather(hardware.Tree(root), failing)
        self.page.click('[data-action="hardware-refresh"]')
        self.wait_for_text("#view", "nothing is called free")
        self.assertNotIn("Free", self.text('[data-disk="sdb"]'))
        self.assertEqual(self.errors, [])

    def seed_usage(self):
        """An hour of usage for the host, a VM and a container, with a gap where nothing was sampled."""
        import math
        import time
        from kvmedge import metrics
        recorder = self.ui.metrics
        now = time.time()
        recorder.timelines.clear()
        for key, kind, name, total, scale in (("host", "host", "This host", 16 * 1024 ** 3, 1.0),
                                              ("vm:" + WEB, "vm", "web", 2 * 1024 ** 3, 0.6),
                                              ("container:shop-db-1", "container", "shop-db-1", None, 0.3)):
            timeline = recorder.timelines[key] = metrics.Timeline(kind, name)
            timeline.total = total
            for index in range(240):
                if 150 <= index < 170:
                    continue  # KVM Edge wasn't running.
                wave = (math.sin(index / 18) + 1) / 2
                timeline.add(now - (239 - index) * 15, {
                    "cpu": scale * (20 + 45 * wave), "memory": scale * (5 + wave) * 1024 ** 3,
                    "read": scale * 4e6 * wave, "written": scale * 9e6 * (1 - wave),
                    "received": scale * 2e6 * (0.5 + wave), "sent": scale * 7e5 * (1.2 - wave)})
        return recorder

    def test_alerts(self):
        self.seed_usage()
        alerting = self.ui.alerting
        alerting.health = lambda: {"maintenance": None, "checks": [{
            "id": "space-agent", "area": "Disk space", "label": "The agent's records", "status": "problem",
            "detail": "Only 80 MiB free.", "fix": None}]}
        alerting.reachability = lambda: []
        alerting.evaluate()
        self.page.goto(f"{self.base}/#alerts")
        self.page.wait_for_selector('[data-alert="check:space-agent"]')
        self.assertIn("Firing", self.text('[data-alert="check:space-agent"]'))
        self.page.wait_for_selector("[data-alert-count]:not([hidden])")
        self.assertEqual(self.text("[data-alert-count]"), "1")
        self.page.wait_for_selector("text=no message is sent until a webhook or email is set up")
        # A threshold, on a VM picked by name.
        self.page.click('button[data-action="alerts-rule"]')
        self.page.select_option("#f-ar-metric", "memory")
        self.assertEqual(self.text("[data-unit]"), "%")
        self.page.select_option("#f-ar-metric", "network")
        self.assertEqual(self.text("[data-unit]"), "MiB/s")
        self.page.select_option("#f-ar-target", f"vm:{WEB}")
        self.page.fill("#f-ar-above", "12.5")
        self.page.fill("#f-ar-minutes", "10")
        self.page.click("#dialog-submit")
        self.page.wait_for_selector(".alerts-rules >> text=Network of web above 12.5 MiB/s for 10 minutes")
        # What's watched.
        self.page.click('[data-action="alerts-watch"]')
        self.page.select_option("#f-aw-checks", "warnings")
        self.page.uncheck("#f-aw-reachability")
        self.page.click("#dialog-submit")
        self.page.wait_for_selector(".alerts-watched >> text=Problems and warnings")
        self.assertEqual(alerting.data["settings"]["reachability"], False)
        # Silencing one alert, then all of them.
        self.page.click('[data-alert="check:space-agent"] [data-action="alerts-silence"]')
        self.page.wait_for_selector('[data-alert="check:space-agent"] >> text=Silenced until')
        self.page.click('.alerts-silence-all [data-hours="4"]')
        self.page.wait_for_selector(".alerts-silenced")
        self.page.click('.alerts-silenced [data-action="alerts-silence"]')
        self.page.wait_for_selector(".alerts-silenced", state="detached")
        self.assertIn("Silenced", self.text(".alerts-events"))
        # Removing the threshold.
        self.page.click('.alerts-rules [data-action="alerts-rule-remove"]')
        self.page.wait_for_selector(".alerts-rules", state="detached")
        self.assertEqual(self.errors, [])

    def test_usage_over_time(self):
        self.seed_usage()
        self.page.goto(f"{self.base}/#host/usage")
        self.page.wait_for_selector('[data-chart="cpu"] path')
        self.assertIn("now", self.text('[data-chart="cpu"] figcaption'))
        self.assertIn("of 16 GiB", self.text('[data-chart="memory"] figcaption'))
        self.assertIn("Read", self.text('[data-chart="disk"] .usage-legend'))
        self.assertIn("Gaps are times nothing was sampled", self.text("#view"))
        # The readout: hover finds the nearest sample and lists every series.
        box = self.page.locator('[data-chart="network"] .usage-plot').bounding_box()
        self.page.mouse.move(box["x"] + box["width"] * 0.5, box["y"] + box["height"] * 0.5)
        tooltip = self.page.locator('[data-chart="network"] .usage-tooltip')
        tooltip.wait_for(state="visible")
        self.assertIn("Received", tooltip.inner_text())
        self.assertIn("Sent", tooltip.inner_text())
        # In the gap, it says so.
        # Step back until the gap: a redraw while stepping (the page polls) can move the readout, so don't count steps.
        plot = self.page.locator('[data-chart="cpu"] .usage-plot')
        tooltip = self.page.locator('[data-chart="cpu"] .usage-tooltip')
        for _ in range(240):
            plot.press("ArrowLeft")  # The locator focuses the plot again if a redraw replaced it.
            if "No sample" in tooltip.inner_text():
                break
        self.assertIn("No sample", tooltip.inner_text())
        # Another object and range.
        self.page.click('[data-usage="container:shop-db-1"] [data-action="usage-show"]')
        self.page.wait_for_selector('[data-usage="container:shop-db-1"].chosen')
        self.page.wait_for_selector(".usage-charts:not(.loading)")
        self.assertIn("of the host's", self.text('[data-chart="cpu"] figcaption'))
        self.page.click('[data-action="usage-range"][data-range="24h"]')
        self.page.wait_for_selector('[data-range="24h"][aria-pressed="true"]')
        self.page.wait_for_selector(".usage-charts:not(.loading)")
        self.assertIn("over 5 minutes each", self.text("#view"))
        self.page.select_option('select[name="usageOf"]', "vm:" + WEB)
        self.page.wait_for_function("() => document.querySelector('[data-chart=cpu] figcaption')?.innerText"
                                    ".includes('of its vCPUs')")
        self.page.click('[data-chart="disk"] summary')
        self.assertGreater(self.page.locator('[data-chart="disk"] .usage-numbers tbody tr').count(), 0)
        # From a running VM's page.
        self.libvirt.domains[WEB]["state"] = "running"
        self.page.click('[data-action="usage-show"][data-key="host"]')
        self.page.goto(f"{self.base}/#guests/{WEB}")
        self.page.click('[data-action="usage-of"]')
        self.page.wait_for_function("() => location.hash === '#host/usage'"
                                    f" && document.querySelector('select[name=usageOf]')?.value === 'vm:{WEB}'")
        self.assertEqual(self.errors, [])

    def test_kvm_edges_own_settings_on_the_host_page(self):
        import json
        copies = self.root / "copies"
        copies.mkdir()
        (copies / "kvm-edge-1.3.0-20261201120000.tar.gz").write_bytes(b"x" * 2048)
        (copies / "kvm-edge-1.4.0-20261202120000-before-restore.tar.gz").write_bytes(b"x")
        self.agent.own_paths["backups"] = copies
        self.page.goto(f"{self.base}/#host")
        self.page.wait_for_selector("[data-own-settings] [data-copy]")
        self.assertIn("never been exported", self.text("[data-own-settings] [data-last-export]"))
        rows = self.page.locator("[data-own-settings] [data-copy]")
        self.assertEqual(rows.count(), 2)
        self.assertIn("Before a restore", rows.nth(0).inner_text())
        self.assertIn("Before an update", rows.nth(1).inner_text())
        self.assertIn("sudo kvm-edge rollback", self.text("[data-own-settings]"))
        self.agent.own_paths["agent"].mkdir(parents=True, exist_ok=True)
        (self.agent.own_paths["agent"] / "exports.json").write_text(json.dumps(
            {"last": {"when": "2026-12-28T10:00:00Z", "file": "/mnt/nas/edge.kvmedge", "secrets": False, "size": 5,
                      "version": "1.4.0"}}))
        self.page.click('[data-action="capabilities-refresh"]')
        self.page.wait_for_function("() => document.querySelector('[data-last-export]')?.innerText.includes('/mnt/nas')")
        self.assertIn("without secrets", self.text("[data-last-export]"))
        self.assertEqual(self.errors, [])

    def test_the_disks_health(self):
        import json
        from kvmedge import hardware, smart
        from tests import fakehardware
        from tests.fakes import Result
        from tests.test_smart import ata, nvme
        root = fakehardware.build(self.root / "hardware")
        self.agent.hardware = lambda: hardware.gather(hardware.Tree(root), lambda: fakehardware.DEFINITIONS)
        bridge = {"smartctl": {"exit_status": 1, "messages": [{"string": "Unknown USB bridge"}]}}
        answers = {"nvme0n1": nvme(), "sda": ata(), "sdc": bridge, "sdb": ata([(5, "Reallocated_Sector_Ct", 98, 8, "")])}
        reads = []

        def smartctl(*command, check=True):
            reads.append(command[-1])
            return Result(0, json.dumps(answers[command[-1].rsplit("/", 1)[-1]]))
        self.agent.disk_health = smart.Health(lambda: smart.read_all(hardware.Tree(root), smartctl))
        self.page.goto(f"{self.base}/#host/hardware")
        health = "word => document.querySelector('[data-disk=sdb] [data-health]')?.innerText.includes(word)"
        self.page.wait_for_function(health, arg="Warning")
        self.assertIn("8 reallocated sectors.", self.text('[data-disk="sdb"] [data-health]'))
        self.assertIn("Healthy 41 °C, 900 hours on, 3% worn", self.text('[data-disk="nvme0n1"] [data-health]'))
        self.assertIn("Unknown USB bridge", self.text('[data-disk="sdc"] [data-health]'))
        self.assertIn("without waking disks that sleep", self.text("#view"))
        # Read again on request.
        answers["sdb"] = ata([(5, "Reallocated_Sector_Ct", 5, 3000, "now")], passed=False)
        self.agent.disk_health.started -= smart.MIN_GAP
        self.page.click('[data-action="disk-health-refresh"]')
        self.page.wait_for_function(health, arg="Failing")
        self.assertEqual(len(reads), 8)
        self.assertEqual(self.errors, [])

    def test_the_network_map_and_its_conflicts(self):
        from tests.test_topology import host_facts
        facts = host_facts()
        facts["listening"].append({"protocol": "tcp", "port": 2222, "address": "0.0.0.0"})
        patch = mock.patch("kvmedge.discovery.host_facts", return_value=facts)
        patch.start()
        self.addCleanup(patch.stop)
        self.page.goto(f"{self.base}/#host")
        self.page.click('.vm-tabs a[href="#host/network"]')
        self.wait_for_text("#view", "Published ports")
        self.assertEqual(self.text("#breadcrumb"), "Host / Network map")
        self.assertIn("Couldn't read Docker's networks and ports", self.text("#view"))
        self.assertIn("192.168.120.0/24", self.text('[data-segment^="kvm-edge:"]'))
        self.assertIn("libvirt", self.text('[data-segment="libvirt:default"]'))
        self.assertIn("Default route", self.text('[data-segment="host:eth0"]'))
        self.assertIn("192.168.120.10:22", self.text('[data-port="tcp/2222"]'))
        self.assertIn("TCP port 2222 is claimed by Port forward to web and by a service on this host",
                      self.text('[data-conflict="port"]'))
        # Checked again once the service is gone.
        facts["listening"].pop()
        with self.page.expect_response(lambda response: "/api/topology?refresh=1" in response.url):
            self.page.click('[data-action="topology-refresh"]')
        self.wait_for_text("#view", "No subnets overlap")
        self.assertEqual(self.errors, [])

    def test_the_system_and_restarting_the_host_as_reviewed(self):
        import socket
        from kvmedge import hardware, hostinfo
        from tests.test_hostinfo import HostInfoTests
        facts = HostInfoTests("test_the_system")
        facts.setUp()
        self.addCleanup(facts.doCleanups)
        name = socket.gethostname()
        found = hostinfo.gather(facts.tree, facts.run_command, hostname=name, machine="x86_64")
        patch = mock.patch("kvmedge.hostinfo.gather", return_value=found)
        patch.start()
        self.addCleanup(patch.stop)
        switched = []
        self.agent.power_switch = switched.append
        self.agent.unit_enabled = lambda unit: True
        self.agent.host_tree = hardware.Tree(facts.root)
        self.libvirt.domains[WEB]["state"] = "running"
        self.page.goto(f"{self.base}/#host")
        self.wait_for_text("[data-system]", "Ubuntu 24.04.1 LTS")
        self.assertIn("1 day, 2 h", self.text("[data-system]"))
        self.assertIn("needs a restart", self.text("[data-reboot-required]"))
        self.assertIn("Failed", self.text('[data-service="docker"]'))
        self.assertIn("Hot", self.text('[data-sensor="nvme/temp1"]'))
        self.page.click('[data-action="host-power"][data-power="reboot"]')
        self.wait_for_text("[data-impact]", f"Type this host's name, {name}")
        self.page.fill("#f-hp-hostname", name)
        self.wait_for_text("[data-impact]", "VM web is saved to disk with its memory")
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", "restarts in a few seconds")
        self.assertEqual(switched, ["reboot"])
        self.assertEqual(self.errors, [])

    def test_maintenance_and_health_show_where_theyre_seen(self):
        self.page.goto(f"{self.base}/#host")
        self.wait_for_text("#view", "The agent")
        self.assertIn("Answering.", self.text("#view"))
        self.assertIn("The web UI's records", self.text("#view"))
        reply = self.agent.handle({"command": "maintenance", "on": True, "reason": "KVM Edge is about to update.",
                                   "minutes": 5})
        self.assertTrue(reply["ok"], reply)
        self.page.click('nav a[data-page="overview"]')
        with self.page.expect_response(lambda response: "/api/status?refresh=1" in response.url):
            self.page.click('[data-action="status-refresh"]')
        self.wait_for_text("#view", "New tasks and applies wait until it's done")
        self.page.click('nav a[data-page="tasks"]')
        self.wait_for_text("#view", "KVM Edge is about to update. New tasks and applies wait")
        self.assertEqual(self.errors, [])

    def with_docker(self):
        """The fake Docker engine of the engine tests, and Compose as in the stack tests."""
        from kvmedge.stacks import Stacks
        from tests.test_docker_engine import EngineCase
        from tests.test_stacks import FAKE_DOCKER
        engine = EngineCase("setUp")
        engine.setUp()
        self.addCleanup(engine.doCleanups)
        fake = engine.path.parent / "docker"
        fake.write_text(FAKE_DOCKER)
        fake.chmod(0o755)
        self.agent.docker = engine.docker
        engine.docker.auth = self.agent.registries.auth_header
        self.agent.stacks = Stacks(engine.path.parent / "stacks", log=lambda _: None, docker=str(fake), tasks=self.agent.tasks)
        self.agent.stacks.engine = lambda: engine.docker
        return engine

    def test_a_container_in_detail_and_a_new_one(self):
        from tests.test_docker_engine import INSPECT, WEB as CONTAINER, Engine
        self.with_docker()
        Engine.state["containers"][CONTAINER]["inspect"] = INSPECT
        self.page.goto(f"{self.base}/#containers")
        self.page.click(f'a[href="#containers/{CONTAINER}"]')
        self.wait_for_text("#view", "unhealthy")
        view = self.page.inner_text("#view")
        for text in ["nginx:1.27", "Unless stopped by hand", "curl: (7) refused", "site_data", "/srv/site/conf", "512 MiB",
                     "POSTGRES_PASSWORD", "--token •••"]:
            self.assertIn(text, view)
        self.assertNotIn("hunter2", view)
        self.page.click('[data-action="docker-detail-reveal"]')
        self.wait_for_text("#view", "hunter2")
        self.page.click('[data-action="docker-detail-hide"]')
        self.page.wait_for_function("() => !document.querySelector('#view').innerText.includes('hunter2')")
        # A new container: its port is kept to this host unless opened, and opening one is asked about first.
        self.page.goto(f"{self.base}/#containers")
        self.page.click('[data-action="docker-container-new"]')
        self.page.fill("#f-ct-image", "nginx:1.27")
        self.page.fill("#f-ct-name", "app")
        self.page.fill("#f-ct-ports", "0.0.0.0:8081:80")
        self.page.fill("#f-ct-mounts", "app_data:/data\ntmpfs:/cache:32")
        self.page.fill("#f-ct-env", "A=1")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("[data-exposed]", "This container would be reachable from other networks")
        self.page.click('[data-action="container-publish-locally"]')
        self.assertEqual(self.page.input_value("#f-ct-ports"), "127.0.0.1:8081:80")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Created and started app.")
        self.wait_for_text("#view", "Created in KVM Edge")
        name, body = Engine.state["created"][0]
        self.assertEqual((name, body["Env"], body["HostConfig"]["PortBindings"]),
                         ("app", ["A=1"], {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8081"}]}))
        self.assertEqual([mount["Type"] for mount in body["HostConfig"]["Mounts"]], ["volume", "tmpfs"])
        # A line that doesn't parse is said so before anything is sent.
        self.page.goto(f"{self.base}/#containers")
        self.page.click('[data-action="docker-container-new"]')
        self.page.fill("#f-ct-image", "nginx:1.27")
        self.page.fill("#f-ct-name", "other")
        self.page.fill("#f-ct-ports", "eighty")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#editor", "Line 1 of the ports")
        self.assertEqual(len(Engine.state["created"]), 1)
        self.assertEqual([error for error in self.errors if "409" not in error], [])  # Refused until accepted.

    def test_a_container_given_a_serial_port_and_a_capability(self):
        from kvmedge import hardware
        from tests import fakehardware
        from tests.test_docker_engine import Engine
        self.with_docker()
        root = Path(fakehardware.build(self.root / "hardware"))
        build = fakehardware.Builder(root)
        for name, usb in (("ttyACM0", "1-3/1-3:1.0/tty/ttyACM0"), ("ttyUSB0", "1-4/1-4:1.0/ttyUSB0/tty/ttyUSB0")):
            build.file(f"/dev/{name}")
            build.dir(f"/sys/devices/pci0000:00/0000:00:14.0/usb1/{usb}")
            build.link(f"/sys/class/tty/{name}", f"/sys/devices/pci0000:00/0000:00:14.0/usb1/{usb}")
        tree = hardware.Tree(root)
        self.agent.hardware = lambda: hardware.gather(tree, lambda: fakehardware.DEFINITIONS)
        self.agent.host_tree = tree
        self.agent.device_context = lambda: {"tree": tree, "inventory": self.agent.hardware(), "runtimes": {"runc"},
                                             "is_char": lambda path: True}
        self.page.goto(f"{self.base}/#containers")
        self.page.click('[data-action="docker-container-new"]')
        self.page.fill("#f-ct-image", "nginx:1.27")
        self.page.fill("#f-ct-name", "zigbee")
        self.page.click("details.nested-options summary")
        # The Zigbee stick VM home has can't go to a container as well.
        self.page.fill("#f-ct-devices", "/dev/ttyUSB0")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#editor", "/dev/ttyUSB0 is a serial port on hardware home has")
        self.page.fill("#f-ct-devices", "/dev/ttyACM0:ro")
        self.page.fill("#f-ct-capAdd", "net_admin")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("[data-exposed]", "would have more of the host than a container normally does")
        self.assertIn("the NET_ADMIN capability", self.text("[data-exposed]"))
        self.page.check('[name="acceptExposed"]')
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Created and started zigbee.")
        name, body = Engine.state["created"][-1]
        self.assertEqual((name, body["HostConfig"]["Devices"], body["HostConfig"]["CapAdd"]),
                         ("zigbee", [{"PathOnHost": "/dev/ttyACM0", "PathInContainer": "/dev/ttyACM0",
                                      "CgroupPermissions": "r"}], ["NET_ADMIN"]))
        self.assertEqual([error for error in self.errors if "409" not in error and "422" not in error], [])

    def test_a_container_is_edited_rolled_back_and_renamed(self):
        from kvmedge import containers
        from tests.test_docker_engine import Engine
        self.with_docker()
        patch = unittest.mock.patch.object(containers, "SETTLE", 0)
        patch.start()
        self.addCleanup(patch.stop)
        app = containers.create(self.agent.docker, {"name": "app", "image": "nginx:1.27", "env": "A=1\n",
                                                    "ports": [{"container": 80, "host": 8081}]}, [])["id"]
        self.page.goto(f"{self.base}/#containers/{app}")
        self.page.click('[data-action="docker-container-edit"]')
        self.assertEqual(self.page.input_value("#f-ct-ports"), "8081:80")
        self.assertEqual(self.page.input_value("#f-ct-env"), "A=1\n")
        self.page.fill("#f-ct-memory", "256")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("[data-diff]", "Memory limit: none → 256 MiB")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Recreating app.")
        self.wait_for_text("#view", "Recreated")
        new = next(key for key, item in Engine.state["containers"].items() if item["summary"]["Names"] == ["/app"])
        self.assertEqual(Engine.state["created"][-1][1]["HostConfig"]["Memory"], 256 * 2 ** 20)
        # The new one's page offers to roll back to the old.
        self.page.goto(f"{self.base}/#containers/{new}")
        self.wait_for_text("#view", "kept, stopped, as app.previous")
        self.page.click('[data-action="docker-container-rollback"]')
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Rolled app back to the container it replaced.")
        self.page.wait_for_url(f"**/#containers/{app}")
        self.page.click('[data-action="docker-container-rename"]')
        self.page.fill("#f-cr-name", "site")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Renamed app to site.")
        self.wait_for_text("#view", "site.previous")
        self.assertEqual(self.errors, [])

    def test_docker_networks_and_volumes(self):
        from kvmedge import dockerobjects
        from tests.test_docker_engine import DB, Engine
        self.with_docker()
        Engine.state["volumes"] = [{"Name": "old", "Driver": "local", "Labels": {}}]
        patch = unittest.mock.patch.object(dockerobjects, "host_networks", return_value=[])
        patch.start()
        self.addCleanup(patch.stop)
        self.page.goto(f"{self.base}/#containers")
        self.page.click('[data-action="docker-network-new"]')
        self.page.fill("#f-dn-name", "apps")
        self.page.fill("#f-dn-subnet", "172.30.0.0/24")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Created the network apps.")
        self.page.click('[data-action="docker-network-connect"][data-network="apps"]')
        self.page.select_option("#f-dc-container", DB)
        self.page.fill("#f-dc-aliases", "pg, database")
        self.page.fill("#f-dc-address", "172.30.0.10")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Connected db to apps.")
        self.assertEqual(Engine.state["containers"][DB]["summary"]["NetworkSettings"]["Networks"]["apps"]["Aliases"], ["pg", "database"])
        self.page.click(f'[data-action="docker-network-disconnect"][data-network="apps"][data-container="{DB}"]')
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Disconnected db from apps.")
        self.page.click('[data-action="docker-network-remove"][data-network="apps"]')
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Removed the network apps.")
        # Volumes: unused ones stand out, sizes come on request, and deleting is reviewed.
        self.wait_for_text("#view", "Not used")
        self.page.click('[data-action="docker-volume-usage"]')
        self.wait_for_text("#view", "1 MiB")
        self.page.click('[data-action="docker-volume-remove"][data-name="old"]')
        self.wait_for_text("[data-impact]", "Volume old, with every file in it")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Deleted the volume old and its data.")
        self.assertEqual(Engine.state["volumes"], [])
        self.assertEqual(self.errors, [])

    def test_logs_processes_and_shell_options(self):
        from tests.test_docker_engine import WEB as CONTAINER, Engine
        self.with_docker()
        self.page.goto(f"{self.base}/#containers")
        self.page.click(f'[data-action="docker-logs"][data-id="{CONTAINER}"]')
        self.page.wait_for_selector("[data-logs] .log-line")
        self.assertEqual(self.page.locator("[data-logs] .stderr").count(), 2)  # Lines 1 and 3 of 0–4 are stderr.
        self.page.fill('[name="search"]', "line 3")
        self.wait_for_text("[data-log-count]", "1 of 5 lines")
        self.page.fill('[name="search"]', "")
        self.page.uncheck('[name="timestamps"]')
        self.assertEqual(self.page.inner_text("[data-logs]").splitlines()[0], "line 0")
        self.page.select_option('[name="stream"]', "err")
        self.page.wait_for_function("() => document.querySelectorAll('[data-logs] .log-line').length === 2")
        with self.page.expect_download() as download:
            self.page.click('[data-action="docker-logs-download"]')
        self.assertTrue(download.value.suggested_filename.startswith("web-"))
        self.page.keyboard.press("Escape")
        # What runs in it.
        self.page.goto(f"{self.base}/#containers/{CONTAINER}")
        self.page.click('[data-action="docker-processes"]')
        self.wait_for_text("#editor", "nginx: worker")
        self.page.keyboard.press("Escape")
        # A shell as another user, in another directory.
        self.page.goto(f"{self.base}/#containers/{CONTAINER}/shell")
        self.wait_for_text("[data-console-status]", "Connected")
        self.page.click(".shell-options summary")
        self.page.select_option('[data-shell-options] [name="shell"]', "sh")
        self.page.fill('[data-shell-options] [name="user"]', "www-data")
        self.page.fill('[data-shell-options] [name="workDir"]', "/srv")
        self.page.click('[data-shell-options] button[type="submit"]')
        for _ in range(50):
            configs = [item["config"] for item in Engine.state["execs"].values()]
            if len(configs) == 2:
                break
            self.page.wait_for_timeout(100)
        self.assertEqual((configs[-1]["Cmd"], configs[-1]["User"], configs[-1]["WorkingDir"]), (["sh"], "www-data", "/srv"))
        self.wait_for_text("[data-console-status]", "Connected")
        self.assertEqual(self.errors, [])

    def test_images_in_detail_tagged_checked_and_cleaned_up(self):
        from tests.test_docker_engine import Engine
        self.with_docker()
        Engine.state["images"][0]["RepoDigests"] = ["nginx@sha256:" + "9" * 64]
        Engine.state["remote"] = {"nginx:1.27": "sha256:" + "8" * 64}
        self.page.goto(f"{self.base}/#containers")
        self.page.click('[data-action="docker-image-detail"][data-image="nginx:1.27"]')
        self.wait_for_text("#editor", "apt-get install nginx")
        self.assertIn("linux/amd64", self.page.inner_text("#editor"))
        self.page.click("#editor button[type=submit]")
        self.page.click('[data-action="docker-image-tag"][data-image="nginx:1.27"]')
        self.page.fill("#f-it-reference", "registry.example.com/web:stable")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Tagged it registry.example.com/web:stable.")
        self.assertIn("registry.example.com/web:stable", Engine.state["images"][0]["RepoTags"])
        self.page.click('[data-action="docker-image-updates"]')
        self.wait_for_text("#notice", "1 tag has a newer image")
        self.page.click('[data-action="docker-pull-update"][data-reference="nginx:1.27"]')
        self.wait_for_text("#notice", "Pulling nginx:1.27.")
        self.page.click('[data-action="docker-prune"][data-what="build-cache"]')
        self.wait_for_text("[data-impact]", "1 build cache entry, about 300 MiB")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Removed 2 build cache entries, freeing 300 MiB.")
        self.assertEqual(self.errors, [])

    def test_registry_logins_pushes_and_tags(self):
        from tests.test_docker_engine import Engine, Registry
        self.with_docker()
        self.agent.registries.opener = Registry()
        self.page.goto(f"{self.base}/#containers")
        self.wait_for_text("#view", "No logins")
        self.page.click('[data-action="docker-registry-login"]')
        self.page.fill("#f-rg-server", "registry.example.com")
        self.page.fill("#f-rg-username", "robot")
        self.page.fill("#f-rg-password", "wrong")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#editor", "bad credentials")
        self.page.fill("#f-rg-password", "right")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Signed in to registry.example.com as robot.")
        self.wait_for_text("#view", "robot")
        self.page.click('[data-action="docker-registry-test"][data-server="registry.example.com"]')
        self.wait_for_text("#notice", "works: Login Succeeded")
        self.page.click('[data-action="docker-registry-tags"][data-server="registry.example.com"]')
        self.page.fill("#f-rt-repository", "team/private")
        self.page.press("#f-rt-repository", "Enter")
        self.wait_for_text("[data-registry-tags]", "3 tags of registry.example.com/team/private")
        self.page.click('[data-registry-pull="registry.example.com/team/private:2.0"]')
        self.wait_for_text("#notice", "Pulling registry.example.com/team/private:2.0.")
        self.assertIn("team/private:2.0", " ".join(Engine.state["pulled"]))
        self.page.click('[data-action="docker-image-tag"][data-image="nginx:1.27"]')
        self.page.fill("#f-it-reference", "registry.example.com/team/web:1")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Tagged it")
        self.page.click('[data-action="docker-push"]')
        self.page.select_option("#f-push-reference", "registry.example.com/team/web:1")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Pushing registry.example.com/team/web:1.")
        self.wait_for_text("#view", "Pushed")
        self.page.click('[data-action="docker-registry-logout"][data-server="registry.example.com"]')
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Signed out of registry.example.com")
        self.assertEqual([error for error in self.errors if "409" not in error], [])

    def test_a_stack_page_with_its_services_start_order_and_files(self):
        import json
        from tests.test_stacks import THREE
        engine = self.with_docker()
        compose = f"services:\n  web:\n    image: nginx\n# config: {json.dumps(THREE)}\n# profiles: debug\n"
        self.agent.stacks.save("shop", compose, "TOKEN=abc", True)
        self.page.goto(f"{self.base}/#containers")
        self.page.click('a.row-link[href="#containers/stack/shop"]')
        self.wait_for_text("#view", "Start order")
        view = self.page.inner_text("#view").lower()  # Headings are shown in capitals.
        for text in ("db runs privileged", "built from ./app", "after app is healthy", "starts first"):
            self.assertIn(text, view)
        self.assertEqual(self.page.inner_text("#breadcrumb"), "Containers / Stacks / shop")
        self.page.click(".compose-reading summary")
        self.assertNotIn("hunter2", self.page.inner_text(".compose-reading"))
        self.page.click('[data-action="docker-stack-edit"]')
        self.page.fill('[data-stack-editor] textarea[name="compose"]', compose + "# edited\n")
        self.page.click('[data-action="stack-tab"][data-tab="env"]')
        self.page.fill('[data-stack-editor] textarea[name="env"]', "TOKEN=xyz")
        self.page.click('[data-action="stack-tab"][data-tab="override"]')
        self.page.fill('[data-stack-editor] textarea[name="override"]', "services:\n  web:\n    restart: always\n")
        self.page.check('[data-stack-editor] [name="profile"][value="debug"]')
        self.page.click('[data-action="docker-stack-check"]')
        self.wait_for_text("[data-stack-result]", "Compose can use it. 4 services, starting in 3 steps.")
        # The draft survived the redraw.
        self.assertIn("# edited", self.page.input_value('[data-stack-editor] textarea[name="compose"]'))
        self.page.click('[data-action="docker-stack-page-save"][data-then="update"]')
        self.wait_for_text("#notice", "Saved stack shop. Updating it")
        directory = engine.path.parent / "stacks" / "shop"
        self.assertEqual(((directory / ".env").read_text(), json.loads((directory / ".kvm-edge.json").read_text())["profiles"]),
                         ("TOKEN=xyz\n", ["debug"]))
        self.assertTrue((directory / "compose.override.yaml").is_file())
        self.page.wait_for_selector("[data-stack-editor]", state="detached")
        self.page.wait_for_selector('[data-action="docker-stack-edit"]')
        self.assertEqual(self.errors, [])

    def test_a_stacks_services_show_health_and_are_acted_on_one_by_one(self):
        import json
        from tests.test_docker_engine import WEB, Engine
        from tests.test_stacks import THREE
        self.with_docker()
        self.agent.stacks.save("shop", f"services:\n  web:\n    image: nginx\n# config: {json.dumps(THREE)}\n", "", True)
        Engine.state["containers"][WEB]["summary"].update({"Status": "Up 2 minutes (unhealthy)", "Labels": {
            "com.docker.compose.project": "shop", "com.docker.compose.service": "app"}})
        self.page.goto(f"{self.base}/#containers/stack/shop")
        self.wait_for_text("#view", "Start order")
        self.assertEqual(self.page.inner_text("td .badge.bad"), "unhealthy")
        self.page.click('[data-action="docker-stack-service"][data-service="app"]')
        self.wait_for_text("#editor", "What to do with app")
        self.assertIn("Build its image again", self.page.inner_text("#editor"))
        self.page.check('[name="serviceAction"][value="scale"]')
        self.page.fill("#f-service-count", "3")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Scaling app to 3 containers.")
        self.wait_for_text("#view", "scaled app to 3")
        # web publishes a fixed host port, so it can't be scaled up, and isn't built here.
        self.page.click('[data-action="docker-stack-service"][data-service="web"]')
        self.wait_for_text("#editor", "What to do with web")
        self.assertTrue(self.page.is_disabled('[name="serviceAction"][value="scale"]'))
        self.assertEqual(self.page.locator('[name="serviceAction"][value="rebuild"]').count(), 0)
        self.assertEqual(self.errors, [])

    def test_a_stack_is_backed_up_and_listed_beside_vms(self):
        from unittest import mock
        from kvmedge import backups, volumes
        engine = self.with_docker()
        self.agent.stacks.save("shop", "services:\n  web:\n    image: nginx:1.27\n", "TOKEN=abc", True)
        trees = tuple(tree for tree in volumes.SYSTEM_TREES if tree != "/tmp")  # The destination is in /tmp.
        for module in (backups, volumes):
            patch = mock.patch.object(module, "SYSTEM_TREES", trees)
            patch.start()
            self.addCleanup(patch.stop)
        (engine.path.parent / "dest").mkdir()
        self.agent.backups.set_passphrase("correct horse battery staple", "")
        destination = self.agent.backups.save_destination({"kind": "local", "name": "NAS",
                                                           "path": str(engine.path.parent / "dest")})["id"]
        self.page.goto(f"{self.base}/#containers/stack/shop")
        self.page.click('[data-action="backup-run"][data-stack="shop"]')
        self.wait_for_text("#editor", "Back up stack shop")
        self.assertTrue(self.page.is_checked('[name="stack"][value="shop"]'))
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Backing up")
        while self.agent.backups.queue:
            self.agent.backups.execute(self.agent.backups.queue.pop(0))
        self.page.goto(f"{self.base}/#backups/{destination}")
        self.wait_for_text("#view", "Stack shop")
        self.page.click('[data-action="backup-stack-info"]')
        self.wait_for_text("#editor", "Stack shop's backup")
        self.assertIn("compose.yaml", self.page.inner_text("#editor"))
        self.page.keyboard.press("Escape")
        self.page.goto(f"{self.base}/#backups")
        self.wait_for_text("#view", "History")
        self.assertIn("Stack shop", self.page.inner_text("#view"))
        self.assertEqual(self.errors, [])

    def test_a_stacks_backups_hold_the_bind_mounts_chosen(self):
        import json
        from unittest import mock
        from kvmedge import backups, volumes
        engine = self.with_docker()
        root = engine.path.parent
        conf = root / "stacks" / "shop" / "nginx.conf"
        config = {"services": {"web": {"image": "nginx:1.27", "volumes": [
            {"type": "bind", "source": str(conf), "target": "/etc/nginx/nginx.conf"},
            {"type": "bind", "source": "/etc/ssl", "target": "/ssl"}]}}}
        self.agent.stacks.save("shop", f"services:\n  web:\n    image: nginx\n# config: {json.dumps(config)}\n", "", True)
        conf.write_text("worker_processes 1;\n")
        trees = tuple(tree for tree in volumes.SYSTEM_TREES if tree != "/tmp")
        for module in (backups, volumes):
            patch = mock.patch.object(module, "SYSTEM_TREES", trees)
            patch.start()
            self.addCleanup(patch.stop)
        (root / "dest").mkdir()
        self.agent.backups.set_passphrase("correct horse battery staple", "")
        destination = self.agent.backups.save_destination({"kind": "local", "name": "NAS", "path": str(root / "dest")})["id"]
        self.page.goto(f"{self.base}/#containers/stack/shop")
        self.wait_for_text("[data-stack-backup]", "nginx.conf")
        self.assertTrue(self.page.is_disabled('[name="backupBind"][value="/etc/ssl"]'))
        self.assertIn("not this one, it's in a system directory", self.page.inner_text("[data-stack-backup]"))
        self.page.check(f'[name="backupBind"][value="{conf}"]')
        self.page.click('[data-action="docker-stack-backup-settings"]')
        self.wait_for_text("#notice", "shop's backups will hold its files, named volumes, 1 bind mount.")
        self.assertTrue(self.page.is_checked(f'[name="backupBind"][value="{conf}"]'))
        self.agent.backups.run_stacks(["shop"], destination)
        while self.agent.backups.queue:
            self.agent.backups.execute(self.agent.backups.queue.pop(0))
        self.page.goto(f"{self.base}/#backups/{destination}")
        self.page.click('[data-action="backup-stack-info"]')
        self.wait_for_text("#editor", "Bind mounts:")
        self.assertIn(str(conf), self.page.inner_text("#editor"))
        self.assertEqual(self.errors, [])

    def test_a_stacks_backup_is_verified_and_restored_as_a_new_stack(self):
        from unittest import mock
        from kvmedge import backups, volumes
        from tests.test_stacks import compose_with
        engine = self.with_docker()
        root = engine.path.parent
        trees = tuple(tree for tree in volumes.SYSTEM_TREES if tree != "/tmp")
        for module in (backups, volumes):
            patch = mock.patch.object(module, "SYSTEM_TREES", trees)
            patch.start()
            self.addCleanup(patch.stop)
        self.agent.stacks.save("shop", compose_with({"web": {"image": "nginx:1.27", "ports": [
            {"target": 80, "published": "8080", "host_ip": "127.0.0.1", "protocol": "tcp"}]}}), "TOKEN=one", True)
        (root / "dest").mkdir()
        self.agent.backups.set_passphrase("correct horse battery staple", "")
        destination = self.agent.backups.save_destination({"kind": "local", "name": "NAS", "path": str(root / "dest")})["id"]
        self.agent.backups.run_stacks(["shop"], destination)
        while self.agent.backups.queue:
            self.agent.backups.execute(self.agent.backups.queue.pop(0))
        self.page.goto(f"{self.base}/#backups/{destination}")
        self.page.click('[data-action="backup-verify"]')
        self.wait_for_text("#editor", "Nothing is written or restored.")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Verifying")
        while self.agent.backups.queue:
            self.agent.backups.execute(self.agent.backups.queue.pop(0))
        self.assertIn("It's whole", " ".join(self.agent.backups.state()["history"][0]["notes"]))
        self.page.click('[data-action="backup-restore-stack"]')
        self.wait_for_text("#editor", "Preview first")
        self.assertEqual(self.page.input_value("#f-sr-newName"), "shop-restored")
        self.page.fill("#f-sr-newName", "shop-copy")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("[data-restore-preview]", "Stack shop-copy from shop's files")
        self.assertEqual(self.page.inner_text("#dialog-submit"), "Restore")
        self.page.fill('[name="restorePort"][data-key="web:80/tcp"]', "18080")
        self.page.click("#editor button[type=submit]")  # Changed: previewed again.
        self.page.wait_for_function("document.querySelector('[name=restorePort]').dataset.original === '8080' && "
                                    "document.querySelector('[name=restorePort]').value === '18080'")
        self.page.check('[name="restoreStart"]')
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Restoring as a new stack")
        while self.agent.backups.queue:
            self.agent.backups.execute(self.agent.backups.queue.pop(0))
        copy = root / "stacks" / "shop-copy"
        self.assertEqual((copy / ".env").read_text(), "TOKEN=one\n")
        self.assertIn("127.0.0.1:18080:80/tcp", (copy / "compose.override.yaml").read_text())
        self.assertEqual(self.errors, [])

    def test_a_stack_is_replaced_with_its_backup_and_rehearsed(self):
        from unittest import mock
        from kvmedge import backups, volumes
        from tests.test_stacks import compose_with
        engine = self.with_docker()
        root = engine.path.parent
        trees = tuple(tree for tree in volumes.SYSTEM_TREES if tree != "/tmp")
        for module in (backups, volumes):
            patch = mock.patch.object(module, "SYSTEM_TREES", trees)
            patch.start()
            self.addCleanup(patch.stop)
        compose = compose_with({"web": {"image": "nginx:1.27"}})
        self.agent.stacks.save("shop", compose, "TOKEN=one", True)
        (root / "dest").mkdir()
        self.agent.backups.set_passphrase("correct horse battery staple", "")
        destination = self.agent.backups.save_destination({"kind": "local", "name": "NAS", "path": str(root / "dest")})["id"]
        self.agent.backups.run_stacks(["shop"], destination)
        while self.agent.backups.queue:
            self.agent.backups.execute(self.agent.backups.queue.pop(0))
        self.agent.stacks.save("shop", compose, "TOKEN=two", False)
        self.page.goto(f"{self.base}/#backups/{destination}")
        self.page.click('[data-action="backup-replace-stack"]')
        self.wait_for_text("#editor", "Preview first")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("[data-replace-preview]", "Type shop to replace it")
        self.assertEqual(self.page.inner_text("#dialog-submit"), "Replace shop")
        self.page.fill("#f-rp-confirm", "shp")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#dialog-error", "Type the stack's name, shop")
        self.errors.clear()  # The refusal's 400.
        self.page.fill("#f-rp-confirm", "shop")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Replacing shop")
        while self.agent.backups.queue:
            self.agent.backups.execute(self.agent.backups.queue.pop(0))
        self.assertEqual((root / "stacks" / "shop" / ".env").read_text(), "TOKEN=one\n")
        self.page.click('[data-action="backup-rehearse-stack"]')
        self.wait_for_text("#editor", "throwaway stack with no published ports")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Rehearsing")
        self.assertEqual([job.kind for job in self.agent.backups.queue], ["rehearse"])
        self.agent.backups.queue.clear()
        self.assertEqual(self.errors, [])

    def test_a_stacks_backups_can_dump_its_database_and_stop_it(self):
        import json
        self.with_docker()
        config = {"services": {"web": {"image": "nginx:1.27"}, "db": {"image": "postgres:16-alpine"}}}
        self.agent.stacks.save("shop", f"services:\n  web:\n    image: nginx\n# config: {json.dumps(config)}\n", "", True)
        self.page.goto(f"{self.base}/#containers/stack/shop")
        self.wait_for_text("[data-stack-backup]", "PostgreSQL (pg_dumpall)")
        self.assertTrue(self.page.is_checked('[name="backupStop"][value="live"]'))
        self.page.check('[name="backupStop"][value="stop"]')
        self.page.check('[name="backupDump"][value="db"]')
        self.page.click('[data-action="docker-stack-backup-settings"]')
        self.wait_for_text("#notice", "dumps of db. It's stopped while its data is copied, and started again.")
        self.assertEqual(self.agent.stacks.backup_settings("shop")["dumps"], [{"service": "db", "profile": "postgres"}])
        self.assertTrue(self.page.is_checked('[name="backupStop"][value="stop"]'))
        self.assertEqual(self.errors, [])

    def test_a_volume_is_backed_up_and_restored_as_a_new_one(self):
        from unittest import mock
        from kvmedge import backups, volumes
        from tests.test_docker_engine import Engine
        engine = self.with_docker()
        root = engine.path.parent
        Engine.state["volumeRoot"] = str(root / "docker-root")
        Engine.state.setdefault("volumes", []).append({"Name": "pgdata", "Driver": "local", "Labels": {}})
        data = root / "docker-root" / "volumes" / "pgdata" / "_data"
        data.mkdir(parents=True)
        (data / "PG_VERSION").write_text("16\n")
        trees = tuple(tree for tree in volumes.SYSTEM_TREES if tree != "/tmp")
        for module in (backups, volumes):
            patch = mock.patch.object(module, "SYSTEM_TREES", trees)
            patch.start()
            self.addCleanup(patch.stop)
        (root / "dest").mkdir()
        self.agent.backups.set_passphrase("correct horse battery staple", "")
        destination = self.agent.backups.save_destination({"kind": "local", "name": "NAS", "path": str(root / "dest")})["id"]
        self.page.goto(f"{self.base}/#containers")
        self.page.click('[data-action="backup-volume"][data-name="pgdata"]')
        self.wait_for_text("#editor", "Back up volume pgdata")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Backing up")
        while self.agent.backups.queue:
            self.agent.backups.execute(self.agent.backups.queue.pop(0))
        self.page.goto(f"{self.base}/#backups/{destination}")
        self.wait_for_text("#view", "Volume pgdata")
        self.page.click('[data-action="backup-restore-volume"]')
        self.wait_for_text("#editor", "Not in use")
        self.assertEqual(self.page.input_value("#f-vr-newName"), "pgdata-restored")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Restoring")
        while self.agent.backups.queue:
            self.agent.backups.execute(self.agent.backups.queue.pop(0))
        self.assertEqual((root / "docker-root" / "volumes" / "pgdata-restored" / "_data" / "PG_VERSION").read_text(), "16\n")
        self.assertEqual(self.errors, [])

    def test_a_stacks_history_deployments_and_rollback(self):
        from tests.test_stacks import GOOD
        engine = self.with_docker()
        self.agent.stacks.save("shop", GOOD, "TOKEN=one", True)
        self.agent.stacks.save("shop", GOOD.replace("1.27", "1.28"), "TOKEN=two\nNEW=1", False)
        self.page.goto(f"{self.base}/#containers/stack/shop")
        self.wait_for_text("#view", "Rolling back saves an old revision again")
        self.page.click('[data-action="docker-stack-diff"][data-newer="2"]')
        self.wait_for_text("#editor", "+    image: nginx:1.28")
        editor = self.page.inner_text("#editor")
        self.assertIn("Changed: TOKEN", editor)
        self.assertNotIn("TOKEN=two", editor)  # Which variables changed, never their values.
        self.page.click("#editor button[type=submit]")
        self.page.click('[data-action="docker-stack-action"][data-do="up"]')
        self.wait_for_text(".deployments", "Start with revision 2")
        self.wait_for_text(".deployments", "Done")
        self.page.click('[data-action="docker-stack-rollback"][data-revision="1"]')
        self.wait_for_text("#editor", "-    image: nginx:1.28")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Rolled shop back to revision 1, saved as revision 3. Starting it.")
        self.wait_for_text("#view", "Rolled back to revision 1")
        self.wait_for_text(".deployments", "Roll back to 1")
        directory = engine.path.parent / "stacks" / "shop"
        self.assertEqual(((directory / "compose.yaml").read_text(), (directory / ".env").read_text()), (GOOD, "TOKEN=one\n"))
        self.assertEqual(self.errors, [])

    def test_a_project_started_elsewhere_is_adopted(self):
        from tests.test_docker_engine import WEB, Engine
        engine = self.with_docker()
        working = engine.path.parent / "srv" / "site"
        working.mkdir(parents=True)
        (working / "compose.yaml").write_text("services:\n  web:\n    image: nginx:1.27\n")
        (working / ".env").write_text("SECRET=sekrit\n")
        Engine.state["containers"][WEB]["summary"]["Labels"].update({
            "com.docker.compose.service": "web", "com.docker.compose.project.working_dir": str(working),
            "com.docker.compose.project.config_files": str(working / "compose.yaml")})
        self.page.goto(f"{self.base}/#containers")
        self.page.click('[data-action="docker-stack-adopt"][data-name="site"]')
        self.wait_for_text("#editor", f"from {working / 'compose.yaml'}")
        editor = self.page.inner_text("#editor")
        self.assertIn("1 variable", editor)
        self.assertNotIn("sekrit", editor)
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Adopted site. KVM Edge manages it now.")
        self.wait_for_text("#breadcrumb", "Containers / Stacks / site")
        self.wait_for_text("#view", f"Adopted from {working / 'compose.yaml'}")
        self.assertEqual((engine.path.parent / "stacks" / "site" / ".env").read_text(), "SECRET=sekrit\n")
        self.assertEqual(self.errors, [])

    def test_a_stack_from_git_is_reviewed_deployed_and_updated(self):
        import os
        import subprocess
        from kvmedge.gitstacks import GitStacks
        from tests.test_gitstacks import URL, LocalGit
        engine = self.with_docker()
        repository = engine.path.parent / "repository"
        (repository / "deploy").mkdir(parents=True)
        env = {"PATH": os.environ["PATH"], "HOME": str(engine.path.parent), "GIT_CONFIG_GLOBAL": os.devnull,
               "GIT_CONFIG_NOSYSTEM": "1"}

        def commit(subject, image):
            (repository / "deploy" / "compose.yaml").write_text(f"services:\n  web:\n    image: {image}\n")
            for arguments in (["add", "-A"], ["commit", "--quiet", "-m", subject]):
                subprocess.run(["git", "-C", str(repository), "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                                *arguments], check=True, env=env, capture_output=True)

        subprocess.run(["git", "-C", str(repository), "init", "--quiet", "--initial-branch", "main"], check=True, env=env)
        commit("First version", "nginx:1.27")
        self.agent._git_stacks = GitStacks(self.agent.stacks, LocalGit(repository))
        self.page.goto(f"{self.base}/#containers")
        self.page.click('[data-action="docker-stack-git"]')
        self.page.fill("#f-git-name", "shop")
        self.page.fill("#f-git-url", URL)
        self.page.fill("#f-git-path", "deploy")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("[data-git-review]", "First version")
        self.assertIn("+    image: nginx:1.27", self.page.inner_text("[data-git-review]"))
        self.assertEqual(self.page.inner_text("#dialog-submit"), "Create")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Created shop from")
        self.wait_for_text("#breadcrumb", "Containers / Stacks / shop")
        self.wait_for_text("#view", f"Deployed from {URL}, main, in deploy.")
        commit("Second version", "nginx:1.28")
        self.page.click('[data-action="docker-stack-git-check"]')
        self.wait_for_text("#editor", "Second version")
        self.assertIn("+    image: nginx:1.28", self.page.inner_text("#editor"))
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Deployed shop from")
        self.wait_for_text("#view", "Second version")
        self.assertIn("nginx:1.28", (engine.path.parent / "stacks" / "shop" / "compose.yaml").read_text())
        self.assertEqual(self.errors, [])

    def test_stacks_say_what_they_open_and_keep_data_when_removed(self):
        self.with_docker()
        self.page.goto(f"{self.base}/#containers")
        self.wait_for_text("#view", "publishes ports to every network")
        # A stack that would publish on every address: saved only once accepted, or published locally.
        self.page.click('[data-action="docker-stack-new"]')
        self.page.fill('#editor [name="name"]', "demo")
        self.page.uncheck('#editor [name="start"]')
        config = '{"services": {"web": {"ports": [{"target": 80, "published": "8080", "protocol": "tcp"}]}}}'
        self.page.fill('#editor [name="compose"]', f"services:\n  web:\n    image: nginx\n    ports:\n      - 8080:80\n"
                                                   f"# config: {config}\n")
        self.page.click("#dialog-submit")
        self.wait_for_text("#editor", "web publishes 8080 → 80/tcp, on every address of this host")
        self.page.click('#editor [data-action="stack-publish-locally"]')
        self.assertIn('- "127.0.0.1:8080:80"', self.page.input_value('#editor [name="compose"]'))
        self.wait_for_text("#editor", "1 port is now published on 127.0.0.1")
        self.page.click("#dialog-submit")  # The fake Compose still reads the port as public.
        self.wait_for_text("#editor", "Save it with these open")
        self.page.check('#editor [name="acceptExposed"]')
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", "Created stack demo.")
        # Removing keeps the data by default; deleting it is asked for by name.
        self.page.click('[data-action="docker-stack-remove"][data-name="demo"]')
        self.wait_for_text("#editor [data-impact]", "set aside in")
        self.page.check('#editor [name="files"]')
        self.wait_for_text("#editor [data-impact]", "Deleted data can't be got back")
        self.page.click("#dialog-submit")
        self.wait_for_text("#editor", "Type demo to delete its data")
        self.page.uncheck('#editor [name="files"]')
        self.page.wait_for_function("() => !document.querySelector('#dialog-submit').disabled")
        self.page.click("#dialog-submit")
        self.wait_for_text("#view", "Kept from removed stacks")
        self.page.click('[data-action="docker-stack-restore"]')
        self.page.wait_for_function("() => !document.querySelector('#view').innerText.includes('Kept from removed stacks')")
        self.assertTrue((self.agent.stacks.directory / "demo" / "compose.yaml").is_file())
        self.assertEqual([error for error in self.errors if "409" not in error], [])  # Refused until accepted.

    def test_a_vms_hardware_and_what_waits_for_a_restart(self):
        self.libvirt.domains[WEB]["state"] = "running"
        # Saved for the next start: more vCPUs and a watchdog; the running VM has neither.
        saved = self.libvirt.domains[WEB]["xml"]
        self.libvirt.domains[WEB]["xml"] = saved.replace("<vcpu placement='static'>2</vcpu>", "<vcpu placement='static'>4</vcpu>") \
            .replace("</devices>", "<watchdog model='itco' action='reset'/></devices>")
        self.libvirt.domains[WEB]["live"] = saved.replace("</devices>", "<memballoon model='virtio'/></devices>")
        self.page.goto(f"{self.base}/#guests/{WEB}")
        self.wait_for_text("#view", "Restart needed")
        self.assertIn("vCPUs: 2 now, 4 at next start", self.text("#view"))
        self.page.click('.vm-tabs a[href$="/hardware"]')
        # The Overview's restart notice names the balloon too: wait for the Hardware tab's own table.
        self.page.wait_for_selector("table.hardware")
        self.assertIn("Watchdog: added at next start", self.text("#view"))
        self.assertIn("Also added at next start: Watchdog", self.text("#view"))
        self.assertIn("Virtual machines / web / Hardware", self.text("#breadcrumb"))
        self.page.click('[data-action="vm-definition"]')
        self.wait_for_text("#view", "Saved, for its next start")
        self.assertIn("<name>web</name>", self.text("#view"))
        self.assertEqual(self.errors, [])

    def test_installer_media_drives_and_the_iso_library(self):
        isos = self.root / "isos"
        isos.mkdir()
        self.libvirt.pools["default"] = {"path": "/images", "type": "dir", "active": True, "autostart": True}
        self.libvirt.pools["isos"] = {"path": str(isos), "type": "dir", "active": True, "autostart": True}
        for name in ("debian.iso", "virtio-win.iso", "rescue.iso"):
            (isos / name).write_bytes(name.encode() * 100)
            self.libvirt.add_volume(str(isos / name), pool="isos", format="iso")
        # The library: filter by name or kind, and check a download against its publisher's checksum.
        self.page.goto(f"{self.base}/#storage")
        self.wait_for_text("#view", "rescue.iso")
        shown = "n => document.querySelectorAll('tr[data-volume]:not([hidden])').length === n"
        self.page.fill("#volume-filter", "virtio")
        self.page.wait_for_function(shown, arg=1)
        self.assertEqual(self.page.locator("tr[data-volume]:visible").all_inner_texts()[0].split()[0], "virtio-win.iso")
        self.page.fill("#volume-filter", "")
        self.page.wait_for_function(shown, arg=5)
        # Typing survives the page redrawing itself, as it does every few seconds.
        self.page.type("#volume-filter", "res")
        self.page.evaluate("window.dispatchEvent(new HashChangeEvent('hashchange'))")
        self.page.keyboard.type("cue")
        self.assertEqual(self.page.input_value("#volume-filter"), "rescue")
        self.page.wait_for_function(shown, arg=1)
        self.page.fill("#volume-filter", "")
        self.page.wait_for_function(shown, arg=5)
        self.page.check("#volume-filter-isos")
        self.page.wait_for_function(shown, arg=3)
        self.page.click('[data-action="volume-checksum"][data-name="debian.iso"]')
        self.page.wait_for_selector('[data-action="volume-checksum-show"][data-name="debian.iso"]')
        self.assertTrue(self.page.locator("#volume-filter-isos").is_checked())  # Kept across the refresh.
        self.page.click('[data-action="volume-checksum-show"][data-name="debian.iso"]')
        self.wait_for_text("#editor", hashlib.sha256(b"debian.iso" * 100).hexdigest())
        self.page.keyboard.press("Escape")
        # Two drives on a shut-off VM: the installer, and Windows' drivers.
        self.page.goto(f"{self.base}/#guests/{WEB}/hardware")
        for count, iso in enumerate(("debian.iso", "virtio-win.iso"), 1):
            self.page.click('.heading-actions [data-action="vm-cdrom"]')
            self.page.select_option("#f-cd-iso", f"isos/{iso}")
            self.page.click("#editor button[type=submit]")
            self.page.wait_for_selector(f'[data-action="vm-cdrom-remove"] >> nth={count - 1}')
        drives = self.page.locator('[data-action="vm-cdrom-remove"]')
        self.assertEqual(drives.count(), 2)
        first, second = (drives.nth(index).get_attribute("data-target") for index in (0, 1))
        # Booting from the installer, then from the disk once it's installed.
        self.page.click(f'[data-action="vm-boot-first"][data-key="disk:{first}"]')
        self.wait_for_text("#view", "Starts from the installer")
        self.assertIn("Boots 1st", self.page.locator(f'tr:has([data-target="{first}"])').first.inner_text())
        self.page.click('.install-boot [data-action="vm-boot-first"]')
        self.page.wait_for_selector(".install-boot", state="detached")
        self.page.click(f'[data-action="vm-cdrom-remove"][data-target="{second}"]')
        self.wait_for_text("#notice", f"Removed the CD-ROM drive {second}")
        self.assertEqual(self.page.locator('[data-action="vm-cdrom-remove"]').count(), 1)
        self.assertEqual(self.errors, [])

    def test_a_host_disk_given_to_a_vm_and_detached(self):
        from kvmedge import hardware
        from tests import fakehardware
        root = fakehardware.build(self.root / "hardware")
        self.agent.hardware = lambda: hardware.gather(hardware.Tree(root), lambda: fakehardware.DEFINITIONS + [
            (name, texts) for name, texts in self.agent.machines.definitions()])
        self.page.goto(f"{self.base}/#guests/{WEB}/hardware")
        self.page.click('[data-action="vm-host-disk"]')
        self.wait_for_text("#editor", "The host uses sda: sda3: LVM volume vg0-root: the root filesystem")
        self.assertIn("db already has nvme0n1", self.text("#editor"))
        self.assertTrue(self.page.is_disabled('[name="hostDisk"][value="/dev/disk/by-id/ata-Samsung_SSD_870_S5Y1NX0R"]'))
        self.page.check('[name="hostDisk"][value="/dev/disk/by-id/ata-WDC_WD40EFRX_WD-WCC7K0-part1"]')
        self.page.check("#f-hd-readOnly")
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", "has ata-WDC_WD40EFRX_WD-WCC7K0-part1 as")
        self.wait_for_text("#view", "Host disk")
        row = self.page.locator('tr:has-text("ata-WDC_WD40EFRX_WD-WCC7K0-part1")')
        self.assertIn("read-only", row.inner_text())
        # Now it's taken: the whole disk under it can't go to this VM either.
        self.page.click('[data-action="vm-host-disk"]')
        self.wait_for_text("#editor", "already has sdb1")
        self.assertTrue(self.page.is_disabled('[name="hostDisk"][value="/dev/disk/by-id/ata-WDC_WD40EFRX_WD-WCC7K0"]'))
        self.page.keyboard.press("Escape")
        target = row.locator('[data-action="vm-disk-detach"]').get_attribute("data-target")
        row.locator('[data-action="vm-disk-detach"]').click()
        self.wait_for_text("#editor", "It's one of the host's own disks")
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", f"Detached {target}")
        self.assertIn("is left as it is", self.text("#notice"))
        self.assertEqual(self.errors, [])

    def test_a_usb_device_given_by_port_reconnected_and_removed(self):
        from kvmedge import hardware, vms
        from tests import fakehardware
        root = Path(fakehardware.build(self.root / "hardware"))
        # A second keyboard like the first: only the port tells them apart.
        fakehardware.Builder(root).usb("1-5", "/sys/devices/pci0000:00/0000:00:14.0", "046d", "c31c", "00", "Logitech",
                                       "USB Keyboard", devnum=6, interface_class="03")
        self.agent.hardware = lambda: hardware.gather(hardware.Tree(root), lambda: fakehardware.DEFINITIONS + [
            (name, texts) for name, texts in self.agent.machines.definitions()])
        patch = mock.patch.object(vms, "USB_DEVICES", str(root / "sys/bus/usb/devices"))
        patch.start()
        self.addCleanup(patch.stop)
        self.libvirt.domains[WEB]["state"] = "running"
        self.page.goto(f"{self.base}/#guests/{WEB}/hardware")
        self.page.click('[data-action="vm-host-usb"]')
        self.wait_for_text("#editor", "a hub: give a VM the devices behind it instead")
        self.assertIn("home already has Silicon Labs", self.text("#editor"))
        self.assertIn("1-5 is the same kind of device", self.text('[data-usb="1-3"]'))
        self.assertTrue(self.page.is_disabled('[name="hostUsb"][value="1-3"]'))
        self.page.check("#f-usb-byPort")
        self.assertFalse(self.page.is_disabled('[name="hostUsb"][value="1-3"]'))
        self.page.check('[name="hostUsb"][value="1-3"]')
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", "has Logitech USB Keyboard.")
        row = self.page.locator('tr[data-device="hostdev:usb:046d:c31c:1.4"]')
        self.assertIn("Logitech USB Keyboard, in port 1-4 only", row.inner_text())
        row.locator('[data-do="reconnect"]').click()
        self.wait_for_text("#notice", "Reconnected it.")
        row.locator('[data-do="remove"]').click()
        self.wait_for_text("#notice", "The host has it back.")
        self.page.wait_for_selector('tr[data-device^="hostdev:usb"]', state="detached")
        self.assertEqual(self.errors, [])

    def test_a_gpu_with_its_group_and_one_given_back_to_the_host(self):
        from kvmedge import hardware
        from tests import fakehardware
        root = fakehardware.build(self.root / "hardware")
        self.agent.hardware = lambda: hardware.gather(hardware.Tree(root), lambda: fakehardware.DEFINITIONS + [
            (name, texts) for name, texts in self.agent.machines.definitions()])
        self.page.goto(f"{self.base}/#guests/{WEB}/hardware")
        self.page.click('[data-action="vm-host-pci"]')
        self.wait_for_text("#editor", "the host's console display")
        self.assertIn("controls its disk nvme0n1, which db has", self.text('[data-pci-choice="0000:05:00.0"]'))
        self.assertTrue(self.page.is_disabled('[name="hostPci"][value="0000:01:00.0"]'))
        self.assertIn("Its IOMMU group goes with it", self.text('[data-pci-choice="0000:02:00.0"]'))
        self.page.check('[name="hostPci"][value="0000:02:00.0"]')
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", "has NVIDIA Corporation GA104 [GeForce RTX 3070], with 0000:02:00.1.")
        self.wait_for_text("#view", "0000:02:00.1")
        # Removing one removes its group: they can't work apart.
        self.page.click('tr[data-device="hostdev:pci:0000:02:00.1"] [data-do="remove"]')
        self.wait_for_text("#notice", "The host has it back.")
        self.page.wait_for_selector('tr[data-device^="hostdev:pci"]', state="detached")
        # The GPU sits on vfio-pci with no VM: give it back to the host's own driver.
        self.page.goto(f"{self.base}/#host/hardware")
        self.page.click('[data-pci="0000:02:00.0"] [data-action="pci-reattach"]')
        self.wait_for_text("#notice", "Gave NVIDIA Corporation GA104 [GeForce RTX 3070] back to the host's own driver.")
        self.assertIn(["nodedev-reattach", "pci_0000_02_00_0"], self.libvirt.commands)
        self.assertEqual(self.errors, [])

    def test_a_disks_settings(self):
        self.page.goto(f"{self.base}/#guests/{WEB}/hardware")
        self.page.click('[data-action="vm-disk-settings"][data-target="vdb"]')
        self.page.select_option("#f-dk-cache", "none")
        self.page.select_option("#f-dk-discard", "unmap")
        self.page.fill("#f-dk-serial", "data-01")
        self.page.fill("#f-dk-iops", "500")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Saved vdb's settings.")
        self.wait_for_text("#view", "cache none · discard · serial data-01 · 500 IOPS")
        # Native I/O without bypassing the host's cache is refused, and the dialog says why.
        self.page.click('[data-action="vm-disk-settings"][data-target="vdb"]')
        self.page.select_option("#f-dk-cache", "writeback")
        self.page.select_option("#f-dk-io", "native")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#editor", "Native I/O needs")
        self.page.select_option("#f-dk-io", "default")
        self.page.select_option("#f-dk-bus", "sata")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "vdb is now sda")
        self.page.wait_for_selector('[data-action="vm-disk-settings"][data-target="sda"]')
        self.errors = [error for error in self.errors if "409 (Conflict)" not in error]  # The refusal above.
        self.assertEqual(self.errors, [])

    def test_an_interfaces_settings_and_its_address_following_a_new_mac(self):
        nic = "<interface type='network'><mac address='52:54:00:00:00:01'/><source network='kvm-edge'/><model type='virtio'/></interface>"
        for key in ("xml", "live"):
            self.libvirt.domains[WEB][key] = self.libvirt.domains[WEB][key].replace("</devices>", f"{nic}</devices>")
        self.page.goto(f"{self.base}/#guests/{WEB}/hardware")
        self.page.click('[data-action="vm-nic-settings"]')
        self.wait_for_text("#editor", "TCP port 2222, UDP port 2222, app.example.com stop reaching it")
        self.page.uncheck("#f-nc-link")
        self.page.fill("#f-nc-inbound", "100")
        self.page.fill("#f-nc-mtu", "9000")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Saved interface 52:54:00:00:00:01.")
        self.wait_for_text("#view", "MTU 9000 · down 100 Mbit/s")
        self.assertIn("Unplugged", self.text("#view"))
        # A new MAC address: the VM's KVM Edge address follows it, as a revision to apply.
        self.page.click('[data-action="vm-nic-settings"]')
        self.page.click('[data-action="nic-generate-mac"]')
        new_mac = self.page.input_value("#f-nc-newMac")
        self.assertRegex(new_mac, r"^52:54:00(:[0-9a-f]{2}){3}$")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Its KVM Edge address 192.168.120.10 follows it in revision")
        self.wait_for_text("#view", new_mac)
        self.assertIn("KVM Edge address web", self.text("#view"))
        self.assertEqual(self.errors, [])

    def test_the_graphical_console_keys_view_only_clipboard_and_pop_out(self):
        path = self.root / "domain-1-web" / "vnc.sock"
        path.parent.mkdir()
        vnc = FakeVnc(path)
        self.addCleanup(vnc.close)
        self.agent.consoles = Consoles(self.agent.machines, vnc_socket=re.compile(re.escape(str(self.root)) + r"/domain-[^/]+/vnc\.sock"))
        graphics = f"<graphics type='vnc'><listen type='socket' socket='{path}'/></graphics>"
        self.libvirt.domains[WEB]["state"] = "running"
        self.libvirt.domains[WEB]["live"] = self.libvirt.domains[WEB]["live"].replace("</devices>", f"{graphics}</devices>")
        self.page.goto(f"{self.base}/#guests/{WEB}/console")
        self.wait_for_text("[data-console-status]", "Connected")
        # A key combination the browser would keep for itself.
        self.page.select_option("[data-console-keys]", "ctrl-alt-f2")
        self.page.wait_for_function("() => true")
        deadline = time.monotonic() + 5
        while len(vnc.keys) < 6 and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(vnc.keys, [(0xffe3, True), (0xffe9, True), (0xffbf, True),
                                    (0xffbf, False), (0xffe9, False), (0xffe3, False)])
        # View only: nothing reaches the VM, and the choice is remembered.
        self.page.click(".console-options summary")
        self.page.check("[data-console-viewonly]")
        self.wait_for_text("[data-console-status]", "view only")
        self.page.select_option("[data-console-keys]", "escape")
        time.sleep(0.3)
        self.assertEqual(len(vnc.keys), 6)
        self.assertIn('"viewOnly":true', self.page.evaluate("localStorage.getItem('kvm-edge-console')"))
        self.page.uncheck("[data-console-viewonly]")
        self.page.click(".console-options summary")
        # The clipboard, both ways.
        vnc.send_cut_text("copied in the VM")
        self.page.click('[data-console-do="clipboard"]')
        self.page.wait_for_function("() => document.querySelector('[name=clipboard]').value === 'copied in the VM'")
        self.assertIn("has no clipboard agent", self.text("[data-console-form=clipboard]"))
        self.page.fill("[name=clipboard]", "pasted from here")
        self.page.click("[data-console-form=clipboard] button[type=submit]")
        deadline = time.monotonic() + 5
        while not vnc.cut and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(vnc.cut, ["pasted from here"])
        self.page.click('[data-action="vm-clipboard"]')
        self.wait_for_text("#notice", "Added the clipboard agent.")
        self.assertIn("qemu-vdagent", self.libvirt.domains[WEB]["xml"])
        # Popped out: its own window without the sidebar, and this page goes back to the VM.
        with self.page.expect_popup() as opened:
            self.page.click('[data-console-do="popout"]')
        popup = opened.value
        popup.wait_for_function("() => document.querySelector('[data-console-status]')?.innerText.startsWith('Connected')")
        self.assertTrue(popup.url.endswith(f"?popout#guests/{WEB}/console"))
        self.assertFalse(popup.locator(".sidebar").is_visible())
        self.page.wait_for_function(f"() => location.hash === '#guests/{WEB}'")
        popup.close()
        self.assertEqual(self.errors, [])

    def test_boot_order_start_once_and_firmware(self):
        self.page.goto(f"{self.base}/#guests/{WEB}/hardware")
        # The boot order: data first, then the system disk.
        self.page.click('[data-action="vm-boot-order"]')
        self.page.check('[data-boot-key="disk:vda"]')
        self.page.check('[data-boot-key="disk:vdb"]')
        self.page.click('[data-action="boot-move"][data-key="disk:vdb"][data-by="-1"]')
        self.assertEqual(self.page.eval_on_selector_all("[data-boot-item]", "items => items.map(i => i.dataset.bootItem)"),
                         ["disk:vdb", "disk:vda"])
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Saved the boot order.")
        self.page.wait_for_function("() => document.querySelector('#view').innerText.includes('Boots 1st')")
        self.assertEqual(vms.boot_order(ET.fromstring(self.libvirt.domains[WEB]["xml"])), ["disk:vdb", "disk:vda"])
        # Started once from the system disk: it runs from it, and the saved order stays.
        self.page.click('[data-action="vm-boot-once"]')
        self.page.select_option("#f-bo-key", "disk:vda")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Started web. Its next start uses its usual boot order again, from vdb.")
        self.assertEqual(vms.boot_order(ET.fromstring(self.libvirt.domains[WEB]["live"])), ["disk:vda", "disk:vdb"])
        self.assertEqual(vms.boot_order(ET.fromstring(self.libvirt.domains[WEB]["xml"])), ["disk:vdb", "disk:vda"])
        # Firmware: shut off, the dialog warns before a BIOS system is moved to UEFI.
        self.libvirt.domains[WEB]["state"] = "shut off"
        self.libvirt.domains[WEB]["live"] = self.libvirt.domains[WEB]["xml"]
        self.page.reload()
        self.page.click('[data-action="vm-firmware"]')
        self.assertTrue(self.page.locator("[data-firmware-warning]").is_hidden())
        self.assertTrue(self.page.locator('[name="secureBoot"]').is_hidden())
        self.page.select_option("#f-fw-firmware", "uefi")
        self.assertTrue(self.page.locator("[data-firmware-warning]").is_visible())
        self.page.check("#f-fw-secure")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "won't start with UEFI")
        self.wait_for_text("#view", "UEFI, Secure Boot on")
        self.assertEqual(self.errors, [])

    def test_what_the_guest_agent_reports(self):
        from tests.test_guest import ADDRESSES, AGENT, GUESTINFO
        domain = self.libvirt.domains[WEB]
        domain["state"] = "running"
        domain["live"] = domain["xml"].replace("</devices>", f"{AGENT}</devices>")
        self.libvirt.guest = {"info": GUESTINFO, "addresses": ADDRESSES, "freeze": "frozen"}
        self.page.goto(f"{self.base}/#guests/{WEB}")
        self.wait_for_text("#view", "Ubuntu 24.04.1 LTS")
        view = self.text("#view")
        for expected in ("192.168.120.10", "alice", "4.7 GiB of 18.6 GiB", "Its filesystems are frozen"):
            self.assertIn(expected, view)
        self.page.click('[data-action="vm-guest"][data-act="thaw"]')
        self.wait_for_text("#notice", "web's filesystems are thawed")
        self.page.wait_for_selector(".guest-frozen", state="detached")
        self.page.click('[data-action="vm-guest"][data-act="sync-time"]')
        self.wait_for_text("#notice", "web's clock is set from the host's.")
        # Without the channel: offered as a device.
        domain["live"] = domain["xml"]
        self.page.reload()
        self.page.wait_for_selector('[data-action="vm-device"][data-kind="agent"]')
        self.assertEqual(self.errors, [])

    def test_saved_state_several_vms_and_the_start_order(self):
        db = "99999999-2222-3333-4444-555555555555"
        self.libvirt.add("db", db)
        self.libvirt.domains[WEB]["state"] = "running"
        self.page.goto(f"{self.base}/#guests/{WEB}")
        self.page.click('[data-action="vm-power"][data-power="save"]')
        self.wait_for_text("#notice", "Saved web's state and stopped it.")
        self.page.wait_for_selector('[data-action="vm-power"][data-power="discard-save"]')
        self.assertTrue(self.libvirt.domains[WEB]["saved"])
        self.wait_for_text("#view", "Saved")
        # Several at once: one that's already running doesn't stop the other.
        self.libvirt.domains[db]["state"] = "running"
        self.page.goto(f"{self.base}/#guests")
        self.page.click('[data-action="vm-many"]')
        self.page.select_option("#f-many-action", "start")
        self.page.check(f'.many-vms input[value="{WEB}"]')
        self.page.check(f'.many-vms input[value="{db}"]')
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Done for 1 of 2. db is already running.")
        self.assertEqual((self.libvirt.domains[WEB]["state"], self.libvirt.domains[WEB]["saved"]), ("running", False))
        # The start order: db first, then web after 20 seconds.
        self.page.click('[data-action="vm-start-order"]')
        self.page.click(f'[data-action="order-move"][data-uuid="{db}"][data-by="-1"]')
        for uuid in (db, WEB):
            self.page.check(f'[data-order-item="{uuid}"] [data-order-on]')
        self.page.fill(f'[data-order-item="{db}"] [data-order-delay]', "20")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Saved the start order: 2 VMs.")
        self.assertEqual(self.agent.start_order.state()["items"], [{"uuid": db, "delay": 20}, {"uuid": WEB, "delay": 0}])
        self.page.goto(f"{self.base}/#guests/{WEB}")
        self.wait_for_text("#view", "Yes, 2nd in the start order")
        self.assertEqual(self.errors, [])

    def test_copying_moving_and_cloning_disks(self):
        from tests.test_diskcopy import FAKE
        app_vm = "77777777-2222-3333-4444-555555555555"
        images, fast = self.root / "pool-images", self.root / "pool-fast"
        images.mkdir()
        fast.mkdir()
        self.libvirt.pools["local"] = {"path": str(images), "type": "dir", "active": True, "autostart": True}
        self.libvirt.pools["fast"] = {"path": str(fast), "type": "dir", "active": True, "autostart": True}
        (images / "old.vmdk").write_bytes(b"vmdk" * 512)
        (images / ".old.vmdk.info").write_text('{"format": "vmdk"}')
        self.libvirt.add_volume(str(images / "old.vmdk"), "local", format="vmdk")
        (images / "app.qcow2").write_bytes(b"app!" * 512)
        self.libvirt.add_volume(str(images / "app.qcow2"), "local")
        self.libvirt.add("app", app_vm, disks=[("vda", str(images / "app.qcow2"), "disk", "qcow2")])
        script = self.root / "qemu-img"
        script.write_text(FAKE)
        script.chmod(0o755)
        os.environ["FAKE_QEMU_LOG"] = str(self.root / "qemu.log")
        self.addCleanup(os.environ.pop, "FAKE_QEMU_LOG", None)
        self.agent.disk_copy.tool = str(script)
        # A VMware disk, converted into another pool.
        self.page.goto(f"{self.base}/#storage")
        self.page.click('[data-action="volume-copy"][data-name="old.vmdk"]')
        self.assertEqual(self.page.input_value("#f-copy-toName"), "old.qcow2")
        self.assertIn("It's a vmdk image", self.text("#editor"))
        self.page.select_option("#f-copy-toPool", "fast")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Copying old.vmdk. It's on the Tasks page until it's done.")
        self.page.wait_for_function("() => document.querySelector('#view').innerText.includes('Not in use')")
        for _ in range(50):
            if (fast / "old.qcow2").exists():
                break
            self.page.wait_for_timeout(100)
        self.assertEqual((fast / "old.qcow2").read_bytes(), b"vmdk" * 512)
        # Moving app's disk, then cloning app.
        self.page.goto(f"{self.base}/#guests/{app_vm}/hardware")
        self.page.click('[data-action="vm-disk-move"][data-target="vda"]')
        self.assertNotEqual(self.page.input_value("#f-copy-toPool"), "local")  # Another pool than its own.
        self.page.select_option("#f-copy-toPool", "fast")
        self.page.select_option("#f-copy-format", "raw")
        self.assertEqual(self.page.input_value("#f-copy-toName"), "app.raw")
        self.page.check("#f-copy-removeOld")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Moving vda of app.")
        self.page.wait_for_function("() => document.querySelector('#view').innerText.includes('app.raw')")
        self.assertFalse((images / "app.qcow2").exists())
        self.page.goto(f"{self.base}/#guests/{app_vm}")
        self.page.click('[data-action="vm-clone"]')
        self.page.fill("#f-clone-name", "app2")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Cloning app.")
        for _ in range(50):
            if any(domain["name"] == "app2" for domain in self.libvirt.domains.values()):
                break
            self.page.wait_for_timeout(100)
        self.assertTrue((fast / "app2-vda.raw").exists())
        self.assertEqual(self.errors, [])

    def test_lvm_and_smb_pools(self):
        from tests.test_poolkinds import FakeLvm
        lvm = FakeLvm()
        lvm.volumes[2] = ("vmdata", "web-disk", "-wi-a-----")  # No VM here has it open.
        self.agent.storage.system = lvm
        self.agent.storage.devices = lambda: {"/dev/ubuntu-vg/ubuntu-lv", "/dev/ubuntu-vg/swap"}
        self.agent.storage.smb_dir = self.root / "smb"
        self.libvirt.add_volume("/images/a.qcow2", capacity=200 * 2 ** 30)  # More than the pool holds, if it filled.
        devices = mock.patch("kvmedge.poolkinds.host_devices", self.agent.storage.devices)
        smb = mock.patch("kvmedge.poolkinds.smb_client", return_value=True)
        trees = mock.patch("kvmedge.volumes.SYSTEM_TREES", tuple(tree for tree in volumes.SYSTEM_TREES if tree != "/tmp"))
        for patch in (devices, smb, trees):
            patch.start()
            self.addCleanup(patch.stop)
        self.page.goto(f"{self.base}/#storage")
        self.wait_for_text("#view", "% of the pool")
        self.page.click('[data-action="pool-add"]')
        self.page.select_option("#f-pool-kind", "lvm")
        self.assertIn("ubuntu-vg: The host uses ubuntu-lv, swap in it", self.text("#editor"))
        self.assertEqual(self.page.locator("#f-pool-group option").all_inner_texts()[0][:7], "vmdata ")
        self.page.fill("#f-pool-name", "fast")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Added storage pool fast. Its volumes are logical volumes in vmdata")
        self.wait_for_text("#view", "LVM volume group vmdata")
        # An SMB share: the password goes to the agent's credentials file only.
        self.page.click('[data-action="pool-add"]')
        self.page.select_option("#f-pool-kind", "smb")
        self.assertEqual(self.page.inner_text('[data-field="host"] label'), "SMB server")
        self.page.fill("#f-pool-name", "nas")
        self.page.fill("#f-pool-host", "nas.lan")
        self.page.fill("#f-pool-share", "vms")
        self.page.fill("#f-pool-username", "kvm")
        self.page.fill("#f-pool-password", "s3cret")
        self.page.fill("#f-pool-mount", str(self.root / "nas"))
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Added storage pool nas.")
        self.wait_for_text("#view", "SMB share //nas.lan/vms")
        self.assertIn("password=s3cret", (self.root / "smb" / "nas.credentials").read_text())
        audit = (self.root / "ui" / "audit.jsonl").read_text()
        self.assertIn('"pool.create"', audit)
        self.assertNotIn("s3cret", audit)
        self.page.click('[data-action="pool-stop"][data-name="nas"]')
        self.wait_for_text("#notice", "Stopped pool nas.")
        self.assertFalse(self.libvirt.pools["nas"]["active"])
        self.assertEqual(self.errors, [])

    def test_everything_the_firewall_does(self):
        from tests.test_firewallview import LISTING
        host = self.agent.applier.host
        host.ruleset = LISTING
        host.kernel = ("2026-12-29T10:00:01+0000 edge kernel: kvm-edge-drop: IN=eth0 OUT= SRC=203.0.113.9 DST=192.168.1.5 "
                       "PROTO=TCP SPT=51515 DPT=3389\n")
        config = model.upgrade(json.loads(json.dumps(self.ui.store.get()["config"])))
        config["firewall"]["hostInput"] = True
        config["hostRules"] = [{"id": "a" * 32, "name": "SSH", "protocol": "tcp", "ports": "22", "from": []}]
        self.agent.state.data["applied"] = {"revision": 1, "appliedAt": "2026-12-29T09:00:00Z",
                                            "config": json.loads(json.dumps(config))}
        config["firewall"]["logDrops"] = True  # Saved, not applied.
        self.ui.store.update({"revision": self.ui.store.get()["revision"], "config": config})
        self.page.goto(f"{self.base}/#firewall/all")
        self.wait_for_text("#view", "Not known (a guess, from its names)")
        view = self.text("#view")
        for expected in ("Saved, not applied yet", "Logging connections the host firewall drops: off → on",
                         "Into this host SSH", "firewalld", "drops by default", "inet firewalld, inet mystery drop incoming",
                         "203.0.113.9", "3389"):
            self.assertIn(expected, view)
        self.assertEqual(self.page.locator(".fw-tables .badge.good").count(), 1)  # Only its own table is KVM Edge's.
        self.page.click('[data-action="fw-log"][data-on="false"]')
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Turned off logging of dropped connections.")
        self.assertFalse(self.ui.store.get()["config"]["firewall"]["logDrops"])
        self.assertEqual(self.errors, [])

    def test_a_website_for_part_of_a_site_with_several_upstreams(self):
        self.page.goto(f"{self.base}/#routes")
        self.wait_for_text("#view", "app.example.com")
        self.page.click('[data-action="edit-rule"][data-kind="routes"]')
        self.page.click("#editor details.website-options:nth-of-type(2) summary")
        self.page.fill("#f-svc-path", "/api/")
        self.page.check("#f-svc-stripPath")
        self.page.fill("#f-svc-targets", "host:9001")
        self.page.select_option("#f-svc-lbPolicy", "least_conn")
        self.page.fill("#f-svc-healthPath", "/healthz")
        self.page.fill("#f-svc-headers", "X-Forwarded-Prefix: /api")
        self.page.fill("#f-svc-headersDown", "X-Bad: a\"b")
        self.page.click("#dialog-submit")
        self.wait_for_text("#f-svc-headers-msg", "quotes")
        self.page.fill("#f-svc-headersDown", "X-Served-By: {system.hostname}")
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", "Saved app.example.com.")
        route = self.ui.store.get()["config"]["routes"][0]
        self.assertEqual((route["path"], route["stripPath"], route["targets"], route["lbPolicy"], route["healthPath"]),
                         ("/api", True, [{"guestId": "host", "targetPort": 9001}], "least_conn", "/healthz"))
        self.assertEqual(route["headers"], [{"direction": "up", "name": "X-Forwarded-Prefix", "value": "/api"},
                                            {"direction": "down", "name": "X-Served-By", "value": "{system.hostname}"}])
        self.wait_for_text("#view", "2 upstreams")
        view = self.text("#view")
        for expected in ("/api", "Checked at /healthz", "2 headers", "Strips /api"):
            self.assertIn(expected, view)
        self.assertEqual([error for error in self.errors if "status of 422" not in error], [])  # The refused header.

    def test_public_ipv6_and_website_names_inside_a_network(self):
        self.page.goto(f"{self.base}/#network")
        self.page.fill("#f-net-publicAddress6", "fe80::1")
        self.page.click("#ingress-form button[type=submit]")
        self.wait_for_text("#f-net-publicAddress6-msg", "public IPv6 address")
        self.page.fill("#f-net-publicAddress6", "2606:4700::10")
        self.page.click("#ingress-form button[type=submit]")
        self.wait_for_text("#notice", "Ingress settings saved.")
        self.assertEqual(self.ui.store.get()["config"]["network"]["publicAddress6"], "2606:4700::10")
        self.page.goto(f"{self.base}/#dns")
        self.page.click('[data-action="edit-domain"]')
        self.wait_for_text("#editor", "Also answer for your websites")
        self.page.check("#f-dns-websiteNames")
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", "will be named name.internal")
        self.assertTrue(self.ui.store.get()["config"]["networks"][0]["websiteNames"])
        self.assertEqual([error for error in self.errors if "status of 422" not in error], [])  # The refused address.

    def test_an_image_is_built_from_an_uploaded_archive(self):
        from kvmedge.imagebuild import Builder
        from tests.test_imagebuild import INSPECT, Done, FakeProcess, archive
        self.with_docker()
        commands = []

        def run(argv, **options):
            return Done(0, "github.com/docker/buildx v0.12.1 x\n") if argv[1:3] == ["buildx", "version"] else Done(0, INSPECT)

        def popen(argv, **options):
            commands.append(argv)
            return FakeProcess(["#5 [2/2] RUN make", "#6 exporting to image"])

        # In a real install the UI and the agent share /var/lib/kvm-edge/uploads.
        self.agent.builder = Builder(self.agent.stacks, self.ui.uploads, self.root / "agent" / "builds", run=run,
                                     popen=popen, tasks=self.agent.tasks, log=lambda *a: None)
        context = self.root / "app.tar.gz"
        context.write_bytes(archive({"Dockerfile": "FROM busybox\n", "Makefile": "all:\n"}))
        self.page.goto(f"{self.base}/#containers")
        self.page.click('[data-action="docker-build"]')
        self.wait_for_text("#editor", "BuildKit v0.12.1 builds")
        self.assertIn("64-bit Arm", self.text("#editor"))
        self.page.set_input_files("#f-build-file", str(context))
        self.page.fill("#f-build-tag", "myapp:1.0")
        self.page.fill("#f-build-args", "VERSION=1.2")
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", "Building myapp:1.0.")
        self.wait_for_text("#view", "myapp:1.0 from an uploaded archive")
        self.wait_for_text("#view", "Built myapp:1.0.")
        self.assertEqual(commands[0][-2], "--load")
        self.assertIn("VERSION=1.2", commands[0])
        events = [json.loads(line) for line in (self.root / "ui" / "audit.jsonl").read_text().splitlines()]
        build = next(event for event in events if event["action"] == "image.build")
        self.assertNotIn("args", build.get("details", {}))
        self.assertEqual(self.errors, [])

    def test_an_app_from_the_catalog_becomes_a_stack_and_a_website(self):
        self.with_docker()
        self.page.goto(f"{self.base}/#containers")
        self.page.click('[data-action="catalog"]')
        self.wait_for_text("#editor", "Uptime Kuma")
        self.page.click('[data-action="catalog-use"][data-id="whoami"]')
        self.wait_for_text("#editor", "Website hostname")
        self.page.fill("#f-cat-HTTP_PORT", "80")
        self.page.click("#dialog-submit")
        self.wait_for_text("#dialog-error", "Caddy uses ports 80 and 443")
        self.page.fill("#f-cat-HTTP_PORT", "8085")
        self.page.fill("#f-cat-HOSTNAME", "who.example.com")
        self.page.click("#dialog-submit")
        self.wait_for_text("#editor", "Check the new stack")
        self.assertEqual(self.page.input_value("#f-st-name"), "whoami")
        self.assertIn("HTTP_PORT='8085'", self.page.input_value("#f-st-env"))
        self.assertIn("kvm-edge-catalog: whoami 1", self.page.input_value("#f-st-compose"))
        self.page.uncheck('[name="start"]')
        self.page.click("#dialog-submit")
        self.wait_for_text("#editor", "Add a website")
        self.assertEqual(self.page.input_value("#f-svc-domain"), "who.example.com")
        self.assertEqual(self.page.input_value("#f-svc-targetPort"), "8085")
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", "Saved who.example.com.")
        route = self.ui.store.get()["config"]["routes"][-1]
        self.assertEqual((route["domain"], route["guestId"], route["targetPort"]), ("who.example.com", "host", 8085))
        self.assertIn("whoami", self.agent.stacks.names())
        self.assertEqual([error for error in self.errors if "status of 422" not in error], [])  # Port 80, refused.

    def test_a_scheduled_action_and_a_configuration_import(self):
        from kvmedge import configfile
        self.page.goto(f"{self.base}/#schedules")
        self.page.click('[data-action="schedule-edit"]')
        self.page.wait_for_selector("#f-sch-target")
        self.page.select_option("#f-sch-target", WEB)
        self.page.select_option("#f-sch-action", "start")
        self.page.fill("#f-sch-time", "06:15")
        self.page.check('.schedule-days input[value="5"]')
        self.page.fill("#f-sch-name", "Morning start")
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", "Added the schedule.")
        self.wait_for_text("#view", "Start VM web at 06:15, Mon, Tue, Wed, Thu, Fri, Sat")
        [item] = self.ui.schedules.state()["schedules"]
        self.assertEqual((item["target"], item["targetName"], item["days"]), (WEB, "web", [0, 1, 2, 3, 4, 5]))
        # The kind changes what can be chosen: stacks, and their actions.
        self.page.click(f'[data-action="schedule-edit"][data-id="{item["id"]}"]')
        self.page.select_option("#f-sch-kind", "stack")
        self.wait_for_text("#editor", "No stacks to choose from")
        self.page.click(".dialog-actions [data-action=\"close\"]")
        # Run now: the agent starts the VM, and the audit log says the schedule did.
        self.libvirt.domains[WEB]["state"] = "shut off"
        self.page.click(f'[data-action="schedule-run"][data-id="{item["id"]}"]')
        self.wait_for_text("#view", "Done")
        self.assertEqual(self.libvirt.domains[WEB]["state"], "running")
        audit = [json.loads(line) for line in (self.root / "ui" / "audit.jsonl").read_text().splitlines()]
        self.assertIn(("schedule.run", "schedule", "Morning start"),
                      [(event["action"], event["actor"]["kind"], event["actor"]["name"]) for event in audit])
        # The configuration from a file: what it changes first, then a new revision.
        exported = configfile.export(self.ui.store.get())
        exported["config"]["access"]["idleMinutes"] = 45
        path = self.root / "host.kvm-edge-config.json"
        path.write_text(json.dumps(exported))
        before = self.ui.store.get()["revision"]
        self.page.goto(f"{self.base}/#deploy")
        self.page.click('[data-action="config-import"]')
        self.page.set_input_files("#f-imp-file", str(path))
        self.page.click("#dialog-submit")
        self.wait_for_text("[data-import-changes]", "45")
        self.assertEqual(self.ui.store.get()["revision"], before)
        self.page.click("#dialog-submit")
        self.wait_for_text("#notice", f"Imported the configuration as revision {before + 1}.")
        self.assertEqual(self.ui.store.get()["config"]["access"]["idleMinutes"], 45)
        self.assertEqual(self.errors, [])

    def test_a_token_for_prometheus(self):
        import urllib.request
        self.seed_usage()
        self.page.goto(f"{self.base}/#host/usage")
        self.page.click('[data-action="metrics-token"][data-change="create"]')
        self.page.click("#dialog-submit")
        self.page.wait_for_selector("#f-metrics-token")
        token = self.page.input_value("#f-metrics-token")
        self.page.click("#dialog-submit")
        self.wait_for_text("#view", "A token is set")

        def scrape(bearer):
            request = urllib.request.Request(f"{self.base}/metrics", headers={"Authorization": f"Bearer {bearer}"})
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, response.read().decode()
        status, text = scrape(token)
        self.assertEqual(status, 200)
        self.assertIn("kvm_edge_up", text)
        self.page.click('[data-action="metrics-token"][data-change="revoke"]')
        self.page.click("#dialog-submit")
        self.wait_for_text("#view", "No token yet.")
        self.assertFalse(self.ui.metrics_token.allows(f"Bearer {token}"))
        self.assertEqual(self.errors, [])

    def test_a_host_bridge_is_applied_kept_and_rolled_back(self):
        from kvmedge import hostnet
        from tests.test_hostnet import FakeHost, bridged
        host = FakeHost(self.root / "netroot")
        host.applied = bridged
        self.agent.hostnet = hostnet.HostNetwork(self.root / "agent" / "hostnet.json", host.run, root=host.root,
                                                 sleep=lambda _: None, health_seconds=0, spawn=lambda target: target(),
                                                 audit=self.agent.host_network_audit, log=lambda _: None)
        self.addCleanup(self.agent.hostnet.disarm)
        self.page.goto(f"{self.base}/#host/interfaces")
        self.wait_for_text("#view", "50-cloud-init.yaml")
        self.page.click('[data-action="host-net-edit"][data-kind="bridges"]')
        self.page.fill("#f-hn-deviceName", "br0")
        self.page.check('[name="member"][value="eno1"]')
        self.assertTrue(self.page.is_checked("#f-hn-dhcp4"))  # eno1's address came by DHCP.
        self.page.click("#dialog-submit")
        self.wait_for_text("#view", "Not applied yet.")
        self.page.click('[data-action="host-net-review"]')
        self.wait_for_text("#editor", "Bridge br0 added")
        self.assertIn("eno1 taken over", self.text("#editor"))
        self.page.click("#dialog-submit")
        self.wait_for_text("#view", "Keep this change?")
        self.assertTrue((host.root / "etc/netplan" / hostnet.OWN_FILE).exists())
        self.page.click('[data-action="host-network-confirm"]')
        self.wait_for_text("#notice", "Kept the host network change.")
        self.wait_for_text("#view", "br0")
        # A VLAN, then rolled back by hand: the files go back as they were.
        before = (host.root / "etc/netplan" / hostnet.OWN_FILE).read_text()
        self.page.click('[data-action="host-net-edit"][data-kind="vlans"]')
        self.page.fill("#f-hn-deviceName", "vlan20")
        self.page.fill("#f-hn-vlanId", "20")
        self.page.select_option("#f-hn-link", "eno2")
        self.page.click("#dialog-submit")
        self.page.click('[data-action="host-net-review"]')
        self.wait_for_text("#editor", "VLAN vlan20 added")
        self.page.click("#dialog-submit")
        self.wait_for_text("#view", "Keep this change?")
        self.page.click('[data-action="host-network-rollback"]')
        self.wait_for_text("#notice", "Rolled back the host network change because you asked to roll back.")
        self.assertEqual((host.root / "etc/netplan" / hostnet.OWN_FILE).read_text(), before)
        audit = [json.loads(line)["action"] for line in (self.root / "ui" / "audit.jsonl").read_text().splitlines()]
        for action in ("host.network-apply", "host.network-confirm", "host.network-rollback"):
            self.assertIn(action, audit)
        self.assertEqual(self.errors, [])

    def test_cpu_and_memory(self):
        self.libvirt.domcaps = ("<domainCapabilities><cpu><mode name='host-passthrough' supported='yes'/>"
                                "<mode name='custom' supported='yes'><model usable='yes'>Haswell</model></mode></cpu>"
                                "</domainCapabilities>")
        self.page.goto(f"{self.base}/#guests/{WEB}/hardware")
        defined = lambda: vms.parse_domain(self.libvirt.domains[WEB]["xml"])  # noqa: E731
        self.page.click('[data-action="vm-cpu"]')
        self.assertTrue(self.page.locator('[data-cpu-part="custom"]').is_hidden())
        self.page.select_option("#f-cpu-mode", "host-model")
        self.page.fill("#f-cpu-max", "4")
        self.page.select_option("#f-cpu-layout", "manual")
        self.page.fill("#f-cpu-cores", "2")
        self.page.fill("#f-cpu-threads", "2")
        self.page.fill("#f-cpu-cpuset", "0-3")
        self.page.check("#f-cpu-pin")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Saved web's CPU settings.")
        cpu = defined()["cpu"]
        self.assertEqual((cpu["mode"], cpu["topology"]["threads"], cpu["pinned"]), ("host-model", 2, ["0", "1", "2", "3"]))
        self.wait_for_text("#view", "Each vCPU pinned: 0, 1, 2, 3")
        # Memory: a ceiling above what it starts with, and free pages back to the host.
        self.page.click('[data-action="vm-memory"]')
        self.page.fill("#f-mem-max", "4")
        self.page.check("#f-mem-fpr")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Saved web's memory settings.")
        self.assertEqual((defined()["maxMemoryMiB"], defined()["freePageReporting"]), (4096, True))
        self.wait_for_text("#view", "2 GiB up to 4 GiB while it runs")
        self.assertIn("On, free memory goes back to the host", self.text("#view"))
        self.assertEqual(self.errors, [])

    def test_adding_changing_and_removing_other_devices(self):
        self.page.goto(f"{self.base}/#guests/{WEB}/hardware")
        defined = lambda: ET.fromstring(self.libvirt.domains[WEB]["xml"])
        # Added from the chooser: a watchdog, with what it does.
        self.page.click('[data-action="vm-device-add"]')
        self.page.click('.device-choices [data-kind="watchdog"]')
        self.assertTrue(self.page.locator("#dialog-back").is_visible())
        self.page.select_option("#f-dev-watchdogAction", "poweroff")
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Added the watchdog.")
        self.assertIn("powered off once it stops answering", self.text("#notice"))
        self.assertEqual(defined().find("devices/watchdog").attrib, {"model": "i6300esb", "action": "poweroff"})
        # Its row can change or remove it.
        self.page.wait_for_selector('tr[data-device^="watchdog"] [data-do="remove"]')
        self.page.click('tr[data-device^="watchdog"] [data-do="remove"]')
        self.page.click("#editor button[type=submit]")
        self.wait_for_text("#notice", "Removed the watchdog.")
        self.assertIsNone(defined().find("devices/watchdog"))
        # A refusal shows in the dialog: a shared folder needs virtiofsd, and a tag the guest can mount.
        self.page.click('[data-action="vm-device-add"]')
        self.page.click('.device-choices [data-kind="filesystem"]')
        self.page.fill("#f-dev-folder", "/srv/shared")
        self.page.fill("#f-dev-tag", "bad tag")
        self.page.click("#editor button[type=submit]")
        self.page.wait_for_selector("#dialog-error:not([hidden])")
        self.assertRegex(self.text("#dialog-error"), "virtiofsd|Give the folder a tag")
        self.page.click("#dialog-back")
        self.page.wait_for_selector(".device-choices")
        self.assertIsNone(defined().find("devices/filesystem"))
        self.assertEqual([error for error in self.errors if "409" not in error], [])  # The refusal above.


if __name__ == "__main__":
    unittest.main()
