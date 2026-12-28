// A VM's console in the browser: its screen through noVNC, or its serial port as text.
// A container's shell uses the same text console, with its own endpoint.
//
// Opening one is two steps: a POST has the agent open the console and returns a
// single-use ticket (so problems come back as plain messages), then a WebSocket
// presents the ticket and carries the bytes.

import { esc, feature, sendJSON } from "./api.js";
import { Terminal } from "./terminal.js";
import { powerButtons, stateBadge } from "./vms.js";

export const CONSOLE = "console";
export const TEXT = "text";
const LIVE = ["running", "paused", "shutting-down"];
const MAX_TYPED = 4000;
// Characters a US keyboard needs Shift for, so typed text arrives as written.
const SHIFTED = /[A-Z~!@#$%^&*()_+{}|:"<>?]/;
const RETURN = 0xff0d, TAB = 0xff09, SHIFT = 0xffe1;
const CTRL = [0xffe3, "ControlLeft"], ALT = [0xffe9, "AltLeft"];
// Key combinations a browser keeps for itself, or that are awkward to press, sent as key presses.
const fkey = n => [0xffbe + n - 1, `F${n}`];
export const KEYS = {
  "ctrl-alt-backspace": ["Ctrl+Alt+Backspace", [CTRL, ALT, [0xff08, "Backspace"]]],
  ...Object.fromEntries([1, 2, 3, 4, 5, 6, 7].map(n => [`ctrl-alt-f${n}`, [`Ctrl+Alt+F${n}`, [CTRL, ALT, fkey(n)]]])),
  "alt-tab": ["Alt+Tab", [ALT, [TAB, "Tab"]]],
  "alt-f4": ["Alt+F4", [ALT, fkey(4)]],
  super: ["Windows (Super) key", [[0xffeb, "MetaLeft"]]],
  print: ["Print Screen", [[0xff61, "PrintScreen"]]],
  escape: ["Escape", [[0xff1b, "Escape"]]],
};
// How much the screen's updates are compressed: less for a fast link, more for a slow one.
const QUALITY = { best: [9, 2], balanced: [6, 2], low: [2, 9] };
const PREFERENCES = "kvm-edge-console";

function preferences() {
  try {
    return { fit: true, resize: false, viewOnly: false, quality: "balanced", ...JSON.parse(localStorage.getItem(PREFERENCES) || "{}") };
  } catch {
    return { fit: true, resize: false, viewOnly: false, quality: "balanced" };
  }
}

function remember(changes) {
  try {
    localStorage.setItem(PREFERENCES, JSON.stringify({ ...preferences(), ...changes }));
  } catch {
    // Private windows may refuse storage; the choice still holds for this page.
  }
}

// A console window of its own: the same page, without the sidebar.
export function popoutUrl(uuid, text) {
  return `${location.pathname}?popout#guests/${uuid}/console${text ? "/text" : ""}`;
}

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
  const chosen = preferences();
  const check = (name, label, on, hint) => `<label class="check-inline" title="${esc(hint)}"><input type="checkbox" data-console-${name}${on ? " checked" : ""}> ${label}</label>`;
  return `${back}${consoleHeading(vm, mode)}
    <section class="console-panel" data-console="${esc(consoleKey(vm.uuid, mode))}">
      <div class="console-bar">
        <span class="console-status" data-console-status role="status">Connecting…</span>
        <span class="console-tools">
          ${text ? `<span class="console-size" data-console-size></span>${tool("Paste", "paste")}`
            : `${tool("Send Ctrl+Alt+Del", "cad")}
              <label class="sr-only" for="console-keys">Send other keys</label>
              <select id="console-keys" class="console-keys" data-console-keys>
                <option value="">Other keys…</option>
                ${Object.entries(KEYS).map(([key, [label]]) => `<option value="${key}">${esc(label)}</option>`).join("")}
              </select>
              ${tool("Type text…", "type")}${tool("Clipboard", "clipboard")}
              <details class="console-options"><summary class="button small">Display</summary>
                <div class="console-options-body">
                  ${check("fit", "Fit to window", chosen.fit, "Scale the screen to fit, instead of showing it at its own size.")}
                  ${check("resize", "Resize the VM's display to match", chosen.resize, "Asks the guest to change its resolution to this window's size; it needs a guest that allows it.")}
                  ${check("viewonly", "View only", chosen.viewOnly, "Watch without sending keys or mouse movements to the VM.")}
                  <label class="check-inline">Quality <select data-console-quality>
                    ${[["best", "Best (fast link)"], ["balanced", "Balanced"], ["low", "Low bandwidth"]].map(([value, label]) =>
                      `<option value="${value}"${value === chosen.quality ? " selected" : ""}>${label}</option>`).join("")}
                  </select></label>
                </div></details>`}
          ${tool("Pop out", "popout")}${tool("Full screen", "fullscreen")}${tool("Reconnect", "reconnect", true)}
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
      ${text ? "" : clipboardForm(vm)}
      <div class="console-screen${text ? " console-text" : ""}${!text && !chosen.fit ? " actual-size" : ""}" data-console-screen></div>
    </section>
    <p class="hint console-hint">${text
      ? `Click the console to type into it. Ctrl+Shift+C and Ctrl+Shift+V copy and paste. If nothing shows, press Enter.
        The guest has to send its console to the serial port, as Linux does with <code>console=ttyS0</code>; KVM Edge's cloud
        images do, and you sign in there with the console password set when the VM was created.`
      : `Click the screen to type into it. Keys go to the VM until you click outside it.
        The text console works too when the VM has no graphical display or doesn't use it.`}</p>`;
}

// Copy and paste go through QEMU's clipboard agent, which the VM needs, with spice-vdagent in the guest.
function clipboardForm(vm) {
  const agent = (vm.devices || []).some(item => item.clipboard);
  const offer = !agent && vm.persistent && feature("vm.clipboard").available !== false;
  return `<form class="console-form console-clipboard" data-console-form="clipboard" hidden>
      <label for="console-clipboard">The VM's clipboard</label>
      <textarea id="console-clipboard" name="clipboard" rows="3" spellcheck="false"
        placeholder="${agent ? "Text the VM copies shows here. Paste text here to send it to the VM's clipboard." : "Copy and paste needs the clipboard agent."}"></textarea>
      <span><button class="button primary small" type="submit">Send to the VM</button>
        <button class="button small" type="button" data-console-do="clipboard-copy">Copy</button>
        <button class="button small" type="button" data-console-do="clipboard-cancel">Close</button></span>
      <small class="console-form-note">${agent
        ? "Copy and paste work while the guest runs spice-vdagent. Otherwise, <strong>Type text…</strong> types it as key presses."
        : `${esc(vm.name)} has no clipboard agent, so copying works only with <strong>Type text…</strong>.${offer
          ? ` <button class="text-button" type="button" data-action="vm-clipboard" data-uuid="${esc(vm.uuid)}">Add the clipboard agent</button>`
          : feature("vm.clipboard").reason ? ` ${esc(feature("vm.clipboard").reason)}` : ""}`}</small>
    </form>`;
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
    this.options = target.options;  // A shell's choice of shell, user and working directory.
    this.kind = this.shell ? "shell" : mode === TEXT ? "serial" : "graphics";
    this.key = target.key || consoleKey(target.uuid, mode);
    this.endpoint = target.endpoint || `/api/vms/${target.uuid}/console`;
    this.sentSize = "";
    this.screen = panel.querySelector("[data-console-screen]");
    this.stopped = false;
    this.clicked = event => this.click(event);
    this.submitted = event => this.submit(event);
    this.resized = () => this.fit();
    this.clipboardText = "";
    this.changed = event => this.option(event);
    panel.addEventListener("click", this.clicked);
    panel.addEventListener("submit", this.submitted);
    panel.addEventListener("change", this.changed);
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
        ? { cols: this.terminal?.cols || 80, rows: this.terminal?.rows || 24, ...(this.options || {}) } : { kind: this.kind });
    } catch (error) {
      this.ended(error.message);
      return;
    }
    if (this.stopped) return;
    this.exec = answer.shell?.exec;
    this.others = answer.others || 0;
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
    const chosen = preferences();
    rfb.scaleViewport = chosen.fit;
    rfb.resizeSession = chosen.resize;
    rfb.viewOnly = chosen.viewOnly;
    [rfb.qualityLevel, rfb.compressionLevel] = QUALITY[chosen.quality] || QUALITY.balanced;
    rfb.background = "#111";
    rfb.addEventListener("connect", () => {
      this.connectedStatus();
      rfb.focus();
    });
    rfb.addEventListener("clipboard", event => {
      this.clipboardText = event.detail.text;
      const box = this.panel.querySelector('[name="clipboard"]');
      if (box) box.value = this.clipboardText;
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

  connectedStatus() {
    const viewOnly = this.rfb?.viewOnly ? " · view only" : "";
    const others = this.others ? ` · also open in ${this.others} other window${this.others === 1 ? "" : "s"}, which see what you type` : "";
    this.status(`Connected${viewOnly}${others}`, "good");
  }

  // The Display options: each applies at once, and is remembered for the next console.
  option(event) {
    const input = event.target;
    if (input.matches("[data-console-keys]")) {
      this.sendKeys(input.value);
      input.value = "";
      return;
    }
    if (input.matches("[data-console-fit]")) {
      remember({ fit: input.checked });
      if (this.rfb) this.rfb.scaleViewport = input.checked;
      this.screen.classList.toggle("actual-size", !input.checked);
    } else if (input.matches("[data-console-resize]")) {
      remember({ resize: input.checked });
      if (this.rfb) this.rfb.resizeSession = input.checked;
    } else if (input.matches("[data-console-viewonly]")) {
      remember({ viewOnly: input.checked });
      if (this.rfb) {
        this.rfb.viewOnly = input.checked;
        this.connectedStatus();
      }
    } else if (input.matches("[data-console-quality]")) {
      remember({ quality: input.value });
      if (this.rfb) [this.rfb.qualityLevel, this.rfb.compressionLevel] = QUALITY[input.value] || QUALITY.balanced;
    }
  }

  // A key combination: each key pressed in order, then let go in reverse.
  sendKeys(name) {
    const keys = KEYS[name]?.[1];
    if (!this.rfb || !keys) return;
    for (const [keysym, code] of keys) this.rfb.sendKey(keysym, code, true);
    for (const [keysym, code] of [...keys].reverse()) this.rfb.sendKey(keysym, code, false);
    this.rfb.focus();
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
      this.connectedStatus();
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
    } else if (action === "clipboard") {
      const form = this.form("clipboard", true);
      form.elements.clipboard.value = this.clipboardText;
    } else if (action === "clipboard-cancel") {
      this.form("clipboard", false);
      this.rfb?.focus();
    } else if (action === "clipboard-copy") {
      navigator.clipboard?.writeText(this.panel.querySelector('[name="clipboard"]').value)
        .then(() => this.status("Copied to this computer's clipboard.", "good"))
        .catch(() => this.status("The browser didn't allow writing the clipboard. Select the text and copy it.", ""));
    } else if (action === "popout") {
      const opened = window.open(popoutUrl(this.uuid, this.kind === "serial"), `kvm-edge-console-${this.uuid}`,
        "popup,width=1100,height=800");
      if (!opened) {
        this.status("The browser blocked the new window. Allow pop-ups for this page, then try again.", "bad");
        return;
      }
      // One console per VM at a time: this page goes back to the VM, and the new window takes over.
      location.hash = `#guests/${this.uuid}`;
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
    if (form.dataset.consoleForm === "clipboard") {
      this.clipboardText = form.elements.clipboard.value;
      this.rfb?.clipboardPasteFrom(this.clipboardText);
      this.status("Sent to the VM's clipboard. Paste it there as usual.", "good");
      return;
    }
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
    this.panel.removeEventListener("change", this.changed);
    window.removeEventListener("resize", this.resized);
    document.removeEventListener("fullscreenchange", this.resized);
    if (document.fullscreenElement === this.panel) document.exitFullscreen().catch(() => {});
  }
}
