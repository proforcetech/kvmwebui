// A VM's console in the browser: its screen through noVNC, or its serial port as text.
// A container's shell uses the same text console, with its own endpoint.
//
// Opening one is two steps: a POST has the agent open the console and returns a
// single-use ticket (so problems come back as plain messages), then a WebSocket
// presents the ticket and carries the bytes.

import { esc, sendJSON } from "./api.js";
import { Terminal } from "./terminal.js";
import { powerButtons, stateBadge } from "./vms.js";

export const CONSOLE = "console";
export const TEXT = "text";
const LIVE = ["running", "paused", "shutting-down"];
const MAX_TYPED = 4000;
// Characters a US keyboard needs Shift for, so typed text arrives as written.
const SHIFTED = /[A-Z~!@#$%^&*()_+{}|:"<>?]/;
const RETURN = 0xff0d, TAB = 0xff09, SHIFT = 0xffe1;

export function consoleLive(vm) {
  return Boolean(vm) && LIVE.includes(vm.state);
}

export function consoleKey(uuid, mode) {
  return `${uuid}/${mode === TEXT ? TEXT : "graphics"}`;
}

export function consoleHeading(vm, mode) {
  const text = mode === TEXT;
  const tab = (label, href, selected) => `<a role="tab" href="${href}" aria-selected="${selected}"${selected ? ' aria-current="page"' : ""}>${label}</a>`;
  return `<div class="page-heading console-heading"><div><h1>${esc(vm.name)} ${stateBadge(vm)}</h1>
      <p>${text ? "Text console, over the VM's serial port" : "Graphical console"}</p></div>
    <div class="heading-actions">
      <nav class="console-tabs" role="tablist" aria-label="Console">
        ${tab("Graphical", `#guests/${esc(vm.uuid)}/console`, !text)}${tab("Text", `#guests/${esc(vm.uuid)}/console/text`, text)}
      </nav></div></div>`;
}

export function consolePage(vm, mode) {
  const text = mode === TEXT;
  const back = `<a class="back-link" href="#guests/${esc(vm.uuid)}"><span aria-hidden="true">←</span> ${esc(vm.name)}</a>`;
  if (!consoleLive(vm)) {
    return `${back}${consoleHeading(vm, mode)}
      <section class="panel console-off"><h2>${esc(vm.name)} isn't running</h2>
        <p>Start it to use its console.</p><div class="power-actions">${powerButtons(vm)}</div></section>`;
  }
  const tool = (label, action, hidden = false) => `<button class="button small" type="button" data-console-do="${action}"${hidden ? " hidden" : ""}>${label}</button>`;
  return `${back}${consoleHeading(vm, mode)}
    <section class="console-panel" data-console="${esc(consoleKey(vm.uuid, mode))}">
      <div class="console-bar">
        <span class="console-status" data-console-status role="status">Connecting…</span>
        <span class="console-tools">
          ${text ? `<span class="console-size" data-console-size></span>${tool("Paste", "paste")}`
            : `${tool("Send Ctrl+Alt+Del", "cad")}${tool("Type text…", "type")}
              <label class="check-inline"><input type="checkbox" data-console-fit checked> Fit to window</label>`}
          ${tool("Full screen", "fullscreen")}${tool("Reconnect", "reconnect", true)}
        </span>
      </div>
      <form class="console-form" data-console-form="credentials" hidden>
        <label for="console-password">The display asks for a password</label>
        <input id="console-password" name="password" type="password" autocomplete="off" maxlength="256">
        <button class="button primary small" type="submit">Connect</button>
      </form>
      <form class="console-form" data-console-form="type" hidden>
        <label for="console-typed">Text to type into ${esc(vm.name)}, as key presses</label>
        <textarea id="console-typed" name="typed" rows="3" maxlength="${MAX_TYPED}" spellcheck="false"></textarea>
        <span><button class="button primary small" type="submit">Type it</button>
          <button class="button small" type="button" data-console-do="type-cancel">Cancel</button></span>
      </form>
      <div class="console-screen${text ? " console-text" : ""}" data-console-screen></div>
    </section>
    <p class="hint console-hint">${text
      ? `Click the console to type into it. Ctrl+Shift+C and Ctrl+Shift+V copy and paste. If nothing shows, press Enter.
        The guest has to send its console to the serial port, as Linux does with <code>console=ttyS0</code>; KVM Edge's cloud
        images do, and you sign in there with the console password set when the VM was created.`
      : `Click the screen to type into it. Keys go to the VM until you click outside it.
        The text console works too when the VM has no graphical display or doesn't use it.`}</p>`;
}

const reasons = {
  4001: "The text console was opened in another tab or window.",
  4002: "You were signed out.",
};

export class ConsoleSession {
  // target is a VM, or { key, name, endpoint, shell: true } for a container's shell.
  constructor(panel, target, mode) {
    this.panel = panel;
    this.uuid = target.uuid;
    this.name = target.name;
    this.shell = Boolean(target.shell);
    this.kind = this.shell ? "shell" : mode === TEXT ? "serial" : "graphics";
    this.key = target.key || consoleKey(target.uuid, mode);
    this.endpoint = target.endpoint || `/api/vms/${target.uuid}/console`;
    this.sentSize = "";
    this.screen = panel.querySelector("[data-console-screen]");
    this.stopped = false;
    this.clicked = event => this.click(event);
    this.submitted = event => this.submit(event);
    this.resized = () => this.fit();
    panel.addEventListener("click", this.clicked);
    panel.addEventListener("submit", this.submitted);
    panel.querySelector("[data-console-fit]")?.addEventListener("change", event => {
      if (this.rfb) this.rfb.scaleViewport = event.target.checked;
      this.screen.classList.toggle("actual-size", !event.target.checked);
    });
    window.addEventListener("resize", this.resized);
    document.addEventListener("fullscreenchange", this.resized);
    this.connect();
  }

  get element() {
    return this.panel;
  }

  status(message, tone = "") {
    const element = this.panel.querySelector("[data-console-status]");
    element.textContent = message;
    element.className = `console-status ${tone}`;
  }

  ended(message) {
    if (this.stopped) return;
    this.status(message, "bad");
    this.panel.querySelector('[data-console-do="reconnect"]').hidden = false;
    this.form("credentials", false);
  }

  form(name, shown) {
    const form = this.panel.querySelector(`[data-console-form="${name}"]`);
    form.hidden = !shown;
    if (shown) form.querySelector("input, textarea").focus();
    return form;
  }

  async connect() {
    this.status("Connecting…");
    this.panel.querySelector('[data-console-do="reconnect"]').hidden = true;
    let answer;
    try {
      answer = await sendJSON(this.endpoint, "POST", this.shell
        ? { cols: this.terminal?.cols || 80, rows: this.terminal?.rows || 24 } : { kind: this.kind });
    } catch (error) {
      this.ended(error.message);
      return;
    }
    if (this.stopped) return;
    this.exec = answer.shell?.exec;
    this.sentSize = this.terminal ? `${this.terminal.cols}x${this.terminal.rows}` : "80x24";
    const scheme = location.protocol === "https:" ? "wss" : "ws";
    const url = `${scheme}://${location.host}${this.endpoint}?ticket=${encodeURIComponent(answer.ticket)}`;
    if (this.kind === "graphics") await this.graphics(url);
    else this.text(url);
  }

  async graphics(url) {
    let RFB;
    try {
      ({ default: RFB } = await import("./vendor/novnc/core/rfb.js"));
    } catch {
      this.ended("The console's viewer didn't load. Reload the page.");
      return;
    }
    if (this.stopped) return;
    this.screen.replaceChildren();
    const rfb = new RFB(this.screen, url, { wsProtocols: ["binary"], shared: true });
    this.rfb = rfb;
    rfb.scaleViewport = this.panel.querySelector("[data-console-fit]")?.checked ?? true;
    rfb.background = "#111";
    rfb.addEventListener("connect", () => {
      this.status("Connected", "good");
      rfb.focus();
    });
    rfb.addEventListener("disconnect", event => {
      if (this.rfb !== rfb) return;
      this.rfb = null;
      this.ended(event.detail.clean ? `Disconnected. ${this.name} may have shut down or restarted its display.`
        : "The connection to the display was lost.");
    });
    rfb.addEventListener("credentialsrequired", () => {
      this.status("Waiting for the password", "");
      this.form("credentials", true);
    });
    rfb.addEventListener("securityfailure", event => {
      const reason = event.detail.reason ? `: ${event.detail.reason}` : ".";
      this.ended(`The display refused the connection${reason}`);
    });
  }

  text(url) {
    const socket = new WebSocket(url, ["binary"]);
    socket.binaryType = "arraybuffer";
    this.socket = socket;
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    this.screen.replaceChildren();
    this.terminal?.destroy();
    this.terminal = new Terminal(this.screen, {
      onData: data => {
        if (socket.readyState === WebSocket.OPEN) socket.send(encoder.encode(data));
      },
    });
    this.fit();
    socket.addEventListener("open", () => {
      this.status("Connected", "good");
      this.terminal.element.focus();
    });
    socket.addEventListener("message", event => {
      this.terminal.write(decoder.decode(new Uint8Array(event.data), { stream: true }));
    });
    socket.addEventListener("close", event => {
      if (this.socket !== socket) return;
      this.socket = null;
      this.ended(reasons[event.code] || (event.code !== 1000 ? "The connection to the console was lost."
        : this.shell ? "The shell ended." : `The console closed. ${this.name} may have shut down.`));
    });
  }

  // The text console fills its box; the guest is told the size with stty.
  fit() {
    if (!this.terminal) return;
    // Measure a row as the terminal draws one: inline text for the width, the row's box for the height.
    const row = document.createElement("div");
    const probe = document.createElement("span");
    probe.textContent = "M".repeat(20);
    row.append(probe);
    this.terminal.screen.append(row);
    const width = probe.getBoundingClientRect().width / 20 || 8;
    const height = row.getBoundingClientRect().height || 18;
    row.remove();
    const style = getComputedStyle(this.screen);
    const usable = this.screen.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
    const tall = this.screen.clientHeight - parseFloat(style.paddingTop) - parseFloat(style.paddingBottom);
    const cols = Math.max(40, Math.min(250, Math.floor(usable / width)));
    const rows = Math.max(10, Math.min(100, Math.floor(tall / height)));
    if (cols !== this.terminal.cols || rows !== this.terminal.rows) this.terminal.resize(cols, rows);
    const size = this.panel.querySelector("[data-console-size]");
    if (size) {
      size.textContent = `${cols}×${rows}`;
      size.title = this.shell ? "" : `To have programs use the whole console, run: stty rows ${rows} cols ${cols}`;
    }
    // A shell is told its size, as a terminal window tells its programs.
    if (this.shell && this.exec && this.sentSize !== `${cols}x${rows}`) {
      clearTimeout(this.sizeTimer);
      this.sizeTimer = setTimeout(() => {
        this.sentSize = `${cols}x${rows}`;
        sendJSON("/api/docker/shell-resize", "POST", { exec: this.exec, cols, rows }).catch(() => {});
      }, 200);
    }
  }

  click(event) {
    const button = event.target.closest("[data-console-do]");
    if (!button) return;
    const action = button.dataset.consoleDo;
    if (action === "reconnect") {
      this.close();
      this.connect();
    } else if (action === "cad") {
      this.rfb?.sendCtrlAltDel();
      this.rfb?.focus();
    } else if (action === "type") {
      this.form("type", true);
    } else if (action === "type-cancel") {
      this.form("type", false);
    } else if (action === "paste") {
      this.pasteClipboard();
    } else if (action === "fullscreen") {
      if (document.fullscreenElement) document.exitFullscreen();
      else this.panel.requestFullscreen?.().catch(() => {});
    }
  }

  async pasteClipboard() {
    try {
      this.terminal?.paste(await navigator.clipboard.readText());
      this.terminal?.element.focus();
    } catch {
      this.status("The browser didn't allow reading the clipboard. Use Ctrl+Shift+V in the console.", "");
    }
  }

  submit(event) {
    const form = event.target.closest("[data-console-form]");
    if (!form) return;
    event.preventDefault();
    event.stopPropagation();
    if (form.dataset.consoleForm === "credentials") {
      const password = form.elements.password.value;
      form.elements.password.value = "";
      form.hidden = true;
      this.status("Connecting…");
      this.rfb?.sendCredentials({ password });
    } else {
      this.type(form.elements.typed.value);
      form.elements.typed.value = "";
      form.hidden = true;
      this.rfb?.focus();
    }
  }

  // Each character as a key press, for installers and login screens that don't take a paste.
  async type(text) {
    if (!this.rfb || !text) return;
    const { default: keysyms } = await import("./vendor/novnc/core/input/keysymdef.js");
    const press = (keysym, down) => this.rfb?.sendKey(keysym, null, down);
    for (const char of text.replace(/\r\n?/g, "\n").slice(0, MAX_TYPED)) {
      const keysym = char === "\n" ? RETURN : char === "\t" ? TAB : keysyms.lookup(char.codePointAt(0));
      const shift = SHIFTED.test(char);
      if (shift) press(SHIFT, true);
      press(keysym, true);
      press(keysym, false);
      if (shift) press(SHIFT, false);
    }
  }

  close() {
    const { rfb, socket } = this;
    this.rfb = null;
    this.socket = null;
    rfb?.disconnect();
    socket?.close();
  }

  stop() {
    this.stopped = true;
    clearTimeout(this.sizeTimer);
    this.close();
    this.terminal?.destroy();
    this.panel.removeEventListener("click", this.clicked);
    this.panel.removeEventListener("submit", this.submitted);
    window.removeEventListener("resize", this.resized);
    document.removeEventListener("fullscreenchange", this.resized);
    if (document.fullscreenElement === this.panel) document.exitFullscreen().catch(() => {});
  }
}
