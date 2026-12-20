// A small terminal emulator for a VM's serial console.
//
// It understands what a Linux login, a shell, and full-screen programs like editors
// and top send over a serial line (the VT100/xterm sequences in common use), draws
// into rows of spans, and turns keys into the bytes a terminal would send. Colours
// are classes: the page's security policy refuses inline styles in markup.

const DEFAULT = 16;  // colour index meaning "the terminal's own colour"
const BOLD = 1, UNDERLINE = 2, INVERSE = 4, HIDDEN = 8;
const SCROLLBACK = 2000;

// DEC special graphics, which ncurses uses for boxes and lines.
const LINE_DRAWING = {
  "`": "◆", a: "▒", f: "°", g: "±", j: "┘", k: "┐", l: "┌", m: "└", n: "┼", o: "⎺", p: "⎻", q: "─",
  r: "⎼", s: "⎽", t: "├", u: "┤", v: "┴", w: "┬", x: "│", y: "≤", z: "≥", "{": "π", "|": "≠", "}": "£", "~": "·",
};

const KEYS = {
  Enter: "\r", Backspace: "\x7f", Tab: "\t", Escape: "\x1b",
  Insert: "\x1b[2~", Delete: "\x1b[3~", PageUp: "\x1b[5~", PageDown: "\x1b[6~",
  F1: "\x1bOP", F2: "\x1bOQ", F3: "\x1bOR", F4: "\x1bOS", F5: "\x1b[15~", F6: "\x1b[17~", F7: "\x1b[18~",
  F8: "\x1b[19~", F9: "\x1b[20~", F10: "\x1b[21~", F11: "\x1b[23~", F12: "\x1b[24~",
};
const CURSOR_KEYS = { ArrowUp: "A", ArrowDown: "B", ArrowRight: "C", ArrowLeft: "D", Home: "H", End: "F" };

// The nearest of the 16 colours, for 256-colour and true-colour requests.
const PALETTE = [[0, 0, 0], [205, 49, 49], [13, 188, 121], [229, 229, 16], [36, 114, 200], [188, 63, 188], [17, 168, 205],
  [229, 229, 229], [102, 102, 102], [241, 76, 76], [35, 209, 139], [245, 245, 67], [59, 142, 234], [214, 112, 214],
  [41, 184, 219], [255, 255, 255]];

function nearest(r, g, b) {
  let best = 0, distance = Infinity;
  PALETTE.forEach(([pr, pg, pb], index) => {
    const d = (pr - r) ** 2 + (pg - g) ** 2 + (pb - b) ** 2;
    if (d < distance) [best, distance] = [index, d];
  });
  return best;
}

function color256(n) {
  if (n < 16) return n;
  if (n >= 232) {
    const level = 8 + (n - 232) * 10;
    return nearest(level, level, level);
  }
  const cube = n - 16, step = value => (value ? 55 + value * 40 : 0);
  return nearest(step(Math.floor(cube / 36)), step(Math.floor(cube / 6) % 6), step(cube % 6));
}

const escapeHtml = text => text.replace(/[&<>]/g, char => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[char]);

export class Terminal {
  constructor(element, { cols = 80, rows = 24, onData = () => {} } = {}) {
    this.element = element;
    this.onData = onData;
    element.classList.add("terminal");
    element.tabIndex = 0;
    element.setAttribute("role", "log");
    element.setAttribute("aria-label", "Text console");
    this.history = document.createElement("div");
    this.screen = document.createElement("div");
    element.replaceChildren(this.history, this.screen);
    this.keydown = event => this.key(event);
    this.pasted = event => {
      event.preventDefault();
      this.paste(event.clipboardData.getData("text"));
    };
    element.addEventListener("keydown", this.keydown);
    element.addEventListener("paste", this.pasted);
    this.resize(cols, rows);
    this.reset();
  }

  destroy() {
    this.element.removeEventListener("keydown", this.keydown);
    this.element.removeEventListener("paste", this.pasted);
    cancelAnimationFrame(this.frame);
  }

  // ---------- state

  blank() {
    return { ch: " ", attr: this.attr ?? (DEFAULT | DEFAULT << 5) };
  }

  emptyRows(count) {
    return Array.from({ length: count }, () => Array.from({ length: this.cols }, () => ({ ch: " ", attr: DEFAULT | DEFAULT << 5 })));
  }

  reset() {
    this.attr = DEFAULT | DEFAULT << 5;
    this.x = 0;
    this.y = 0;
    this.wrapPending = false;
    this.top = 0;
    this.bottom = this.rows - 1;
    this.charsets = ["B", "B"];
    this.shift = 0;
    this.modes = { wrap: true, cursor: true, appCursor: false, insert: false, origin: false, bracketedPaste: false };
    this.saved = null;
    this.alternate = null;
    this.grid = this.emptyRows(this.rows);
    this.parser = { state: "ground", params: "", private: "", text: "" };
    this.history.replaceChildren();
    this.dirtyAll();
  }

  resize(cols, rows) {
    const old = this.grid;
    this.cols = cols;
    this.rows = rows;
    this.screen.replaceChildren(...Array.from({ length: rows }, () => document.createElement("div")));
    if (!old) return;
    this.grid = this.emptyRows(rows);
    // Keep the bottom of the old screen, where the prompt usually is.
    const offset = Math.max(0, Math.min(old.length - rows, this.y - rows + 1));
    for (let y = 0; y < rows && y + offset < old.length; y++) {
      for (let x = 0; x < cols && x < old[y + offset].length; x++) this.grid[y][x] = old[y + offset][x];
    }
    this.y = Math.min(Math.max(0, this.y - offset), rows - 1);
    this.x = Math.min(this.x, cols - 1);
    this.top = 0;
    this.bottom = rows - 1;
    this.dirtyAll();
  }

  dirtyAll() {
    this.dirty = new Set(Array.from({ length: this.rows }, (_, index) => index));
    this.schedule();
  }

  touch(y) {
    this.dirty.add(y);
    this.schedule();
  }

  schedule() {
    if (this.frame) return;
    this.frame = requestAnimationFrame(() => {
      this.frame = 0;
      this.draw();
    });
  }

  // ---------- drawing

  rowHtml(row, cursorX = -1) {
    let html = "", run = "", runClass = null;
    const flush = () => {
      if (run) html += runClass ? `<span class="${runClass}">${escapeHtml(run)}</span>` : escapeHtml(run);
      run = "";
    };
    row.forEach((cell, x) => {
      let fg = cell.attr & 31, bg = (cell.attr >> 5) & 31;
      const flags = cell.attr >> 10;
      if (flags & BOLD && fg < 8) fg += 8;
      if (flags & INVERSE) [fg, bg] = [bg === DEFAULT ? "bg" : bg, fg === DEFAULT ? "fg" : fg];
      const classes = [];
      if (fg !== DEFAULT) classes.push(`t-f${fg}`);
      if (bg !== DEFAULT) classes.push(`t-b${bg}`);
      if (flags & BOLD) classes.push("t-bold");
      if (flags & UNDERLINE) classes.push("t-under");
      if (flags & HIDDEN) classes.push("t-hidden");
      if (x === cursorX) classes.push("t-cursor");
      const name = classes.join(" ") || null;
      if (name !== runClass) {
        flush();
        runClass = name;
      }
      run += cell.ch;
    });
    flush();
    return html;
  }

  draw() {
    const parent = this.element;
    // Follow new output unless the history above is being read.
    const following = parent.scrollHeight - parent.scrollTop - parent.clientHeight < 40;
    const lines = this.screen.children;
    for (const y of this.dirty) {
      if (y >= this.rows) continue;
      const cursorX = this.modes.cursor && y === this.y ? Math.min(this.x, this.cols - 1) : -1;
      lines[y].innerHTML = this.rowHtml(this.grid[y], cursorX) || " ";
    }
    this.dirty.clear();
    if (following) parent.scrollTop = parent.scrollHeight;
  }

  // ---------- output from the guest

  write(text) {
    const oldY = this.y;
    for (const char of text) this.feed(char);
    this.touch(oldY);
    this.touch(this.y);
  }

  feed(char) {
    const parser = this.parser;
    const code = char.codePointAt(0);
    switch (parser.state) {
      case "ground":
        if (code < 0x20 || code === 0x7f) return this.control(code);
        return this.print(char);
      case "escape":
        return this.escape(char);
      case "charset":
        this.charsets[parser.slot] = char;
        parser.state = "ground";
        return;
      case "skip":  // ESC # 8 and the like: one more character, then done.
        parser.state = "ground";
        return;
      case "csi":
        if (code === 0x1b) {
          parser.state = "escape";
          return;
        }
        if (code < 0x20) return this.control(code);  // C0 controls work inside sequences
        if (/[0-9;:]/.test(char)) parser.params += char;
        else if (/[?>=<!]/.test(char) && !parser.params) parser.private += char;
        else if (code >= 0x20 && code <= 0x2f) parser.intermediate += char;
        else if (code >= 0x40 && code <= 0x7e) {
          parser.state = "ground";
          this.csi(char, parser.params, parser.private, parser.intermediate);
        } else parser.state = "ground";
        return;
      case "string":  // OSC, DCS, APC, PM: read to BEL or ESC \ and ignore (window titles and such).
        if (code === 0x07) parser.state = "ground";
        else if (code === 0x1b) parser.state = "stringEscape";
        return;
      case "stringEscape":
        parser.state = char === "\\" ? "ground" : "string";
        return;
      default:
        parser.state = "ground";
    }
  }

  control(code) {
    switch (code) {
      case 0x08:
        if (this.x > 0) this.x = Math.min(this.x, this.cols - 1) - 1;
        this.wrapPending = false;
        break;
      case 0x09:
        this.x = Math.min(this.cols - 1, (Math.floor(this.x / 8) + 1) * 8);
        break;
      case 0x0a: case 0x0b: case 0x0c:
        this.lineFeed();
        break;
      case 0x0d:
        this.x = 0;
        this.wrapPending = false;
        break;
      case 0x0e:
        this.shift = 1;
        break;
      case 0x0f:
        this.shift = 0;
        break;
      case 0x1b:
        Object.assign(this.parser, { state: "escape", params: "", private: "", intermediate: "" });
        break;
      default:
        break;  // BEL and the rest: nothing to show.
    }
  }

  escape(char) {
    const parser = this.parser;
    parser.state = "ground";
    switch (char) {
      case "[": Object.assign(parser, { state: "csi", params: "", private: "", intermediate: "" }); break;
      case "]": case "P": case "_": case "^": case "X": parser.state = "string"; break;
      case "(": Object.assign(parser, { state: "charset", slot: 0 }); break;
      case ")": Object.assign(parser, { state: "charset", slot: 1 }); break;
      case "*": case "+": case "-": case ".": case "/": case "%": Object.assign(parser, { state: "charset", slot: 2 }); break;
      case "#": parser.state = "skip"; break;
      case "7": this.saveCursor(); break;
      case "8": this.restoreCursor(); break;
      case "D": this.lineFeed(); break;
      case "E": this.x = 0; this.lineFeed(); break;
      case "M": this.reverseIndex(); break;
      case "c": this.reset(); break;
      default: break;  // ESC = and ESC > (keypad modes), ESC \ (string end): nothing to do.
    }
  }

  print(char) {
    const set = this.charsets[this.shift] ?? "B";
    if (set === "0" && LINE_DRAWING[char]) char = LINE_DRAWING[char];
    if (this.wrapPending) {
      this.wrapPending = false;
      if (this.modes.wrap) {
        this.x = 0;
        this.lineFeed();
      }
    }
    const row = this.grid[this.y];
    if (this.modes.insert) {
      row.splice(this.x, 0, { ch: char, attr: this.attr });
      row.length = this.cols;
    } else row[this.x] = { ch: char, attr: this.attr };
    this.touch(this.y);
    if (this.x >= this.cols - 1) this.wrapPending = true;
    else this.x += 1;
  }

  lineFeed() {
    this.wrapPending = false;
    if (this.y === this.bottom) this.scrollUp(1);
    else if (this.y < this.rows - 1) this.moveTo(this.x, this.y + 1);
  }

  reverseIndex() {
    if (this.y === this.top) this.scrollDown(1);
    else if (this.y > 0) this.moveTo(this.x, this.y - 1);
  }

  moveTo(x, y) {
    this.touch(this.y);
    this.x = Math.max(0, Math.min(this.cols - 1, x));
    this.y = Math.max(0, Math.min(this.rows - 1, y));
    this.wrapPending = false;
    this.touch(this.y);
  }

  scrollUp(count) {
    for (let i = 0; i < count; i++) {
      const [gone] = this.grid.splice(this.top, 1);
      this.grid.splice(this.bottom, 0, Array.from({ length: this.cols }, () => this.blank()));
      // Lines leaving the whole main screen go to the history above it.
      if (this.top === 0 && !this.alternate) this.keep(gone);
    }
    for (let y = this.top; y <= this.bottom; y++) this.dirty.add(y);
    this.schedule();
  }

  scrollDown(count) {
    for (let i = 0; i < count; i++) {
      this.grid.splice(this.bottom, 1);
      this.grid.splice(this.top, 0, Array.from({ length: this.cols }, () => this.blank()));
    }
    for (let y = this.top; y <= this.bottom; y++) this.dirty.add(y);
    this.schedule();
  }

  keep(row) {
    const line = document.createElement("div");
    line.innerHTML = this.rowHtml(row) || " ";
    this.history.append(line);
    while (this.history.childElementCount > SCROLLBACK) this.history.firstElementChild.remove();
  }

  saveCursor() {
    this.saved = { x: this.x, y: this.y, attr: this.attr, charsets: [...this.charsets], shift: this.shift };
  }

  restoreCursor() {
    const saved = this.saved ?? { x: 0, y: 0, attr: DEFAULT | DEFAULT << 5, charsets: ["B", "B"], shift: 0 };
    this.moveTo(saved.x, saved.y);
    this.attr = saved.attr;
    this.charsets = [...saved.charsets];
    this.shift = saved.shift;
  }

  erase(y, from, to) {
    for (let x = from; x < to; x++) this.grid[y][x] = this.blank();
    this.touch(y);
  }

  csi(final, paramText, marker, intermediate) {
    const params = paramText.split(";").map(item => parseInt(item.split(":")[0], 10));
    const n = (index = 0, fallback = 1) => (Number.isNaN(params[index]) || params[index] === undefined || params[index] === 0
      ? fallback : params[index]);
    const raw = (index = 0) => (Number.isNaN(params[index]) ? 0 : params[index] ?? 0);
    if (intermediate) return;  // DECSCUSR (cursor shape) and other rarities.
    if (marker && !"?".includes(marker) && final !== "c") return;
    const offset = this.modes.origin ? this.top : 0;
    switch (final) {
      case "@": {
        const row = this.grid[this.y];
        row.splice(this.x, 0, ...Array.from({ length: n() }, () => this.blank()));
        row.length = this.cols;
        this.touch(this.y);
        break;
      }
      case "A": this.moveTo(this.x, Math.max(this.y - n(), this.y >= this.top ? this.top : 0)); break;
      case "B": case "e": this.moveTo(this.x, Math.min(this.y + n(), this.y <= this.bottom ? this.bottom : this.rows - 1)); break;
      case "C": case "a": this.moveTo(this.x + n(), this.y); break;
      case "D": this.moveTo(Math.min(this.x, this.cols - 1) - n(), this.y); break;
      case "E": this.moveTo(0, this.y + n()); break;
      case "F": this.moveTo(0, this.y - n()); break;
      case "G": case "`": this.moveTo(n() - 1, this.y); break;
      case "H": case "f": this.moveTo(n(1) - 1, n(0) - 1 + offset); break;
      case "I": for (let i = 0; i < n(); i++) this.control(0x09); break;
      case "Z": this.moveTo((Math.ceil(this.x / 8) - n()) * 8, this.y); break;
      case "d": this.moveTo(this.x, n() - 1 + offset); break;
      case "J": {
        const mode = raw();
        if (mode === 0) {
          this.erase(this.y, this.x, this.cols);
          for (let y = this.y + 1; y < this.rows; y++) this.erase(y, 0, this.cols);
        } else if (mode === 1) {
          for (let y = 0; y < this.y; y++) this.erase(y, 0, this.cols);
          this.erase(this.y, 0, Math.min(this.x + 1, this.cols));
        } else if (mode === 2 || mode === 3) {
          for (let y = 0; y < this.rows; y++) this.erase(y, 0, this.cols);
          if (mode === 3) this.history.replaceChildren();
        }
        break;
      }
      case "K": {
        const mode = raw();
        if (mode === 0) this.erase(this.y, Math.min(this.x, this.cols), this.cols);
        else if (mode === 1) this.erase(this.y, 0, Math.min(this.x + 1, this.cols));
        else this.erase(this.y, 0, this.cols);
        break;
      }
      case "L": case "M": {
        if (this.y < this.top || this.y > this.bottom) break;
        const [top, saved] = [this.top, this.alternate];
        this.top = this.y;
        this.alternate = this.alternate || true;  // inserted or deleted lines never go to the history
        if (final === "L") this.scrollDown(Math.min(n(), this.bottom - this.y + 1));
        else this.scrollUp(Math.min(n(), this.bottom - this.y + 1));
        this.top = top;
        this.alternate = saved;
        this.x = 0;
        break;
      }
      case "P": {
        const row = this.grid[this.y];
        row.splice(this.x, Math.min(n(), this.cols - this.x));
        while (row.length < this.cols) row.push(this.blank());
        this.touch(this.y);
        break;
      }
      case "S": this.withoutHistory(() => this.scrollUp(n())); break;
      case "T": if (!marker) this.scrollDown(n()); break;
      case "X": this.erase(this.y, this.x, Math.min(this.cols, this.x + n())); break;
      case "b": {
        const previous = this.grid[this.y][Math.max(0, this.x - 1)].ch;
        for (let i = 0; i < Math.min(n(), 1000); i++) this.print(previous);
        break;
      }
      case "c":
        if (!marker) this.onData("\x1b[?1;2c");  // "a VT100 with advanced video"
        else if (marker === ">") this.onData("\x1b[>0;10;0c");
        break;
      case "n":
        if (raw() === 5) this.onData("\x1b[0n");
        else if (raw() === 6) this.onData(`\x1b[${this.y + 1 - offset};${Math.min(this.x, this.cols - 1) + 1}R`);
        break;
      case "h": case "l": this.setModes(marker, params, final === "h"); break;
      case "m": this.sgr(params); break;
      case "r": {
        const top = n(0) - 1, bottom = (params[1] ? params[1] : this.rows) - 1;
        if (top < bottom && bottom < this.rows) {
          this.top = top;
          this.bottom = bottom;
          this.moveTo(0, this.modes.origin ? top : 0);
        }
        break;
      }
      case "s": if (!marker) this.saveCursor(); break;
      case "u": if (!marker) this.restoreCursor(); break;
      default: break;  // Window manipulation, tab stops, and the like aren't needed on a serial line.
    }
  }

  withoutHistory(action) {
    const saved = this.alternate;
    this.alternate = this.alternate || true;
    action();
    this.alternate = saved;
  }

  setModes(marker, params, on) {
    for (const mode of params) {
      if (!marker) {
        if (mode === 4) this.modes.insert = on;
        continue;
      }
      switch (mode) {
        case 1: this.modes.appCursor = on; break;
        case 6: this.modes.origin = on; this.moveTo(0, on ? this.top : 0); break;
        case 7: this.modes.wrap = on; break;
        case 25: this.modes.cursor = on; this.touch(this.y); break;
        case 2004: this.modes.bracketedPaste = on; break;
        case 47: case 1047: case 1049: this.switchScreen(on, mode === 1049); break;
        default: break;
      }
    }
  }

  // Full-screen programs draw on a second screen and give the first one back afterwards.
  switchScreen(on, cursor) {
    if (on && !this.alternate) {
      if (cursor) this.saveCursor();
      this.alternate = { grid: this.grid, top: this.top, bottom: this.bottom };
      this.grid = this.emptyRows(this.rows);
    } else if (!on && this.alternate && this.alternate !== true) {
      this.grid = this.alternate.grid;
      this.alternate = null;
      if (cursor) this.restoreCursor();
    }
    this.top = 0;
    this.bottom = this.rows - 1;
    this.dirtyAll();
  }

  sgr(params) {
    let fg = this.attr & 31, bg = (this.attr >> 5) & 31, flags = this.attr >> 10;
    for (let i = 0; i < params.length; i++) {
      const p = Number.isNaN(params[i]) ? 0 : params[i];
      if (p === 0) [fg, bg, flags] = [DEFAULT, DEFAULT, 0];
      else if (p === 1) flags |= BOLD;
      else if (p === 4) flags |= UNDERLINE;
      else if (p === 7) flags |= INVERSE;
      else if (p === 8) flags |= HIDDEN;
      else if (p === 22) flags &= ~BOLD;
      else if (p === 24) flags &= ~UNDERLINE;
      else if (p === 27) flags &= ~INVERSE;
      else if (p === 28) flags &= ~HIDDEN;
      else if (p >= 30 && p <= 37) fg = p - 30;
      else if (p === 39) fg = DEFAULT;
      else if (p >= 40 && p <= 47) bg = p - 40;
      else if (p === 49) bg = DEFAULT;
      else if (p >= 90 && p <= 97) fg = p - 90 + 8;
      else if (p >= 100 && p <= 107) bg = p - 100 + 8;
      else if (p === 38 || p === 48) {
        let value = null;
        if (params[i + 1] === 5) {
          value = color256(params[i + 2] || 0);
          i += 2;
        } else if (params[i + 1] === 2) {
          value = nearest(params[i + 2] || 0, params[i + 3] || 0, params[i + 4] || 0);
          i += 4;
        }
        if (value !== null && p === 38) fg = value;
        else if (value !== null) bg = value;
      }
    }
    this.attr = fg | bg << 5 | flags << 10;
  }

  // ---------- input to the guest

  key(event) {
    if (event.isComposing || event.metaKey) return;
    let data = null;
    const { key, ctrlKey, altKey, shiftKey } = event;
    // Ctrl+Shift+C and Ctrl+Shift+V stay the browser's copy and paste.
    if (ctrlKey && shiftKey && (key === "C" || key === "V" || key === "c" || key === "v")) return;
    if (CURSOR_KEYS[key]) {
      const final = CURSOR_KEYS[key];
      data = this.modes.appCursor ? `\x1bO${final}` : `\x1b[${final}`;
    } else if (key === "Tab" && shiftKey) data = "\x1b[Z";
    else if (KEYS[key]) data = KEYS[key];
    else if (key.length === 1 && ctrlKey && !altKey) {
      const upper = key.toUpperCase();
      if (upper >= "A" && upper <= "Z") data = String.fromCharCode(upper.charCodeAt(0) - 64);
      else if (key === " " || key === "@" || key === "2") data = "\x00";
      else if ("[3".includes(key)) data = "\x1b";
      else if ("\\4".includes(key)) data = "\x1c";
      else if ("]5".includes(key)) data = "\x1d";
      else if ("^6".includes(key)) data = "\x1e";
      else if ("_-7".includes(key)) data = "\x1f";
      else if ("?8".includes(key)) data = "\x7f";
    } else if (key.length === 1 || [...key].length === 1) data = key;
    if (data === null) return;
    if (altKey && !ctrlKey && data.length === 1) data = `\x1b${data}`;
    event.preventDefault();
    this.element.scrollTop = this.element.scrollHeight;
    this.onData(data);
  }

  paste(text) {
    if (!text) return;
    const lines = text.replace(/\r\n?/g, "\n").replace(/\n/g, "\r");
    this.onData(this.modes.bracketedPaste ? `\x1b[200~${lines}\x1b[201~` : lines);
  }
}
