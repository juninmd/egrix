// What capture.mjs records, in order. Scenes that change state come last.
export default async function ({ key, shot, gif, launch, sleep, run, report }) {
  // Still screenshots.
  await launch();
  await shot("dashboard-summary");
  key("s"); key("s"); await shot("dashboard-summary-7-days");
  key("s");
  key("2"); await shot("dashboard-secrets");
  key("o"); await shot("dashboard-rotate");
  key("esc"); await sleep(400);
  key("enter"); await shot("dashboard-transcript");
  key("esc"); await sleep(400);
  key("/"); for (const c of "token") key(c); key("enter"); await shot("dashboard-secrets-filter");
  key("esc"); await sleep(400);
  key("3"); await shot("dashboard-egress");
  key("?"); await shot("dashboard-help");

  // The same findings outside the dashboard.
  await report("html-report");
  await run("redact", "grep -hoE '(export|git push)[^\"]*' .codex/sessions/2026/12/01/*.jsonl | egrix redact");

  // GIF 1: a tour of the three screens.
  await launch();
  await gif("tour", [
    { hold: 10 },
    { key: "down", hold: 4 },
    { key: "enter", hold: 10 },
    { key: "down", hold: 4 },
    { key: "enter", hold: 14 },
    { key: "esc", hold: 4 },
    { key: "3", hold: 10 },
    { key: "down", hold: 3 },
    { key: "down", hold: 3 },
    { key: "enter", hold: 14 },
    { key: "esc", hold: 4 },
    { key: "s", hold: 6 },
    { key: "s", hold: 8 },
  ]);

  // GIF 2: filter and group the secrets.
  await launch();
  await gif("filter", [
    { key: "2", hold: 8 },
    { key: "/", hold: 2 },
    { type: "token", hold: 2 },
    { key: "enter", hold: 10 },
    { key: "esc", hold: 6 },
    { key: "g", hold: 8 },
    { key: "g", hold: 8 },
    { key: "g", hold: 8 },
  ]);

  // GIF 3: resolve a leak: open the provider's page, rotate, mask. This writes to the fixture.
  await launch();
  await gif("resolve", [
    { key: "2", hold: 8 },
    { key: "down", hold: 3 },
    { key: "down", hold: 6 },
    { key: "o", hold: 16 },
    { key: "esc", hold: 4 },
    { key: "t", hold: 10 },
    { key: "m", hold: 12 },
    { key: "y", wait: 800, hold: 14 },
    { key: "1", hold: 14 },
  ]);
  key("2"); await shot("dashboard-secrets-resolved");
  key("1"); await shot("dashboard-after-resolve");
}
