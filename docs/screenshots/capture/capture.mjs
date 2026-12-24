// Drive the egrix dashboard in a real pseudo-terminal, render it with xterm.js
// in Chromium, and save screenshots and GIFs.
// Usage: node capture.mjs <egrix-binary> <fake-home> <out-dir>
import { spawn, execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import fs from "node:fs";
import path from "node:path";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright"); // the globally installed Playwright
const [bin, home, out] = process.argv.slice(2);
const COLS = 128, ROWS = 34;
const here = path.dirname(new URL(import.meta.url).pathname);
const xtermDir = path.dirname(require.resolve("@xterm/xterm/package.json"));

const theme = {
  background: "#0d1117", foreground: "#d6dbe1", cursor: "#0d1117",
  black: "#1b1f24", red: "#ff5f56", green: "#3fb950", yellow: "#e3b341",
  blue: "#58a6ff", magenta: "#bc8cff", cyan: "#39c5cf", white: "#c9d1d9",
  brightBlack: "#6e7681", brightRed: "#ff7b72", brightGreen: "#56d364", brightYellow: "#f2cc60",
  brightBlue: "#79c0ff", brightMagenta: "#d2a8ff", brightCyan: "#56d4dd", brightWhite: "#f0f6fc",
};

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1400, height: 900 }, deviceScaleFactor: 1 });
await page.setContent(`<html><head><style>${fs.readFileSync(path.join(xtermDir, "css/xterm.css"))}
  body{margin:0;background:#0d1117} #wrap{display:inline-block;padding:18px 20px;background:#0d1117}</style></head>
  <body><div id="wrap"><div id="t"></div></div></body></html>`);
await page.addScriptTag({ path: path.join(xtermDir, "lib/xterm.js") });
await page.evaluate(({ COLS, ROWS, theme }) => {
  window.term = new Terminal({ cols: COLS, rows: ROWS, fontFamily: "JetBrains Mono", fontSize: 15, lineHeight: 1.15, theme, cursorBlink: false, cursorInactiveStyle: "none", drawBoldTextInBrightColors: false });
  term.open(document.getElementById("t"));
}, { COLS, ROWS, theme });
await page.evaluate(() => document.fonts.ready);

const env = { ...process.env, HOME: home, USERPROFILE: home, EGRIX_NO_UPDATE: "1", TERM: "xterm-256color", COLORTERM: "truecolor",
  XDG_CONFIG_HOME: path.join(home, ".config"), XDG_DATA_HOME: path.join(home, ".local/share") };
let child = null;
let chain = Promise.resolve();
// Start a fresh dashboard on a clean screen; closes the previous one.
async function launch() {
  if (child) { child.stdin.write("q"); await new Promise((r) => setTimeout(r, 300)); child.kill(); }
  await chain;
  await page.evaluate(() => term.reset());
  child = spawn("python3", ["-I", path.join(here, "ptyrun.py"), String(COLS), String(ROWS), bin], { env, cwd: home });
  child.stdout.on("data", (d) => {
    const b64 = d.toString("base64");
    chain = chain.then(() => page.evaluate((s) => new Promise((r) => term.write(Uint8Array.from(atob(s), (c) => c.charCodeAt(0)), r)), b64));
  });
  await settle(1500);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const settle = async (ms = 600) => { await sleep(ms); await chain; };
const KEYS = { enter: "\r", esc: "\x1b", down: "\x1b[B", up: "\x1b[A" };
const key = (k) => child.stdin.write(KEYS[k] ?? k);
const wrap = page.locator("#wrap");
const shot = async (name) => { await settle(); await wrap.screenshot({ path: path.join(out, name + ".png") }); console.log("shot", name); };

// GIF recording: grab frames while a scripted sequence plays.
async function gif(name, steps) {
  const dir = fs.mkdtempSync("/tmp/frames-");
  let n = 0;
  const grab = async (hold = 1) => {
    await chain;
    const p = path.join(dir, String(n).padStart(4, "0") + ".png");
    await wrap.screenshot({ path: p });
    for (let i = 1; i < hold; i++) fs.copyFileSync(p, path.join(dir, String(n + i).padStart(4, "0") + ".png"));
    n += hold;
  };
  for (const s of steps) {
    if (s.key) { key(s.key); await sleep(s.wait ?? 350); }
    if (s.type) { for (const c of s.type) { key(c); await sleep(90); await grab(1); } }
    await grab(s.hold ?? 6);
  }
  const palette = path.join(dir, "palette.png");
  execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-framerate", "6", "-i", path.join(dir, "%04d.png"), "-vf", "palettegen=max_colors=64", palette]);
  execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-framerate", "6", "-i", path.join(dir, "%04d.png"), "-i", palette,
    "-lavfi", "scale=960:-1:flags=lanczos[x];[x][1:v]paletteuse=dither=none", "-loop", "0", path.join(out, name + ".gif")]);
  fs.rmSync(dir, { recursive: true });
  console.log("gif", name);
}

// Type a shell command into a clean screen, run it and keep the picture trimmed to its output.
async function run(name, command) {
  child.stdin.write("q"); await sleep(300); child.kill(); await chain;
  await page.evaluate(() => term.reset());
  const text = execFileSync("sh", ["-c", `${command} 2>&1`], { env: { ...env, PATH: `${path.dirname(bin)}:${env.PATH}` }, cwd: home }).toString();
  const lines = await page.evaluate((t) => new Promise((r) => term.write(t, () => r(term.buffer.active.cursorY + 1))),
    `\x1b[36m$\x1b[0m ${command}\r\n${text.trimEnd().replaceAll("\n", "\r\n")}`);
  const box = await wrap.boundingBox();
  const height = 36 + (box.height - 36) * lines / ROWS;
  await page.screenshot({ path: path.join(out, name + ".png"), clip: { ...box, height } });
  console.log("run", name);
}

// The HTML report, opened from disk like a user would.
async function report(name) {
  const file = path.join(home, "report.html");
  fs.writeFileSync(file, execFileSync("sh", ["-c", `"${bin}" scan --html || [ $? -eq 1 ]`], { env, cwd: home }));
  const tab = await browser.newPage({ viewport: { width: 1192, height: 818 }, colorScheme: "dark" });
  await tab.goto("file://" + file);
  await tab.screenshot({ path: path.join(out, name + ".png") });
  await tab.close();
  console.log("report", name);
}

const ctx = { key, shot, gif, settle, sleep, launch, run, report };
const script = await import(path.join(here, "scenes.mjs"));
await script.default(ctx);
key("q"); await sleep(300); child.kill();
await browser.close();
