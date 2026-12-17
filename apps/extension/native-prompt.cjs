// CI-only. Never target a developer's desktop or a persistent Chrome profile.
const { execFileSync } = require("node:child_process");
const assert = require("node:assert/strict");
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
function isolatedDisplay() {
  assert.equal(process.env.GITHUB_ACTIONS, "true");
  assert.match(process.env.DISPLAY || "", /^:\d+$/);
  const displays = execFileSync("ps", ["-C", "Xvfb", "-o", "args="], {
    encoding: "utf8",
  });
  assert(displays.split(/\s+/).includes(process.env.DISPLAY), "Expected Xvfb");
}
function words() {
  const image = execFileSync("import", ["-window", "root", "png:-"], {
    maxBuffer: 8 * 1024 * 1024,
  });
  const enlarged = execFileSync(
    "convert",
    [
      "png:-",
      "-resize",
      "250%",
      "-colorspace",
      "Gray",
      "-sharpen",
      "0x1",
      "png:-",
    ],
    { input: image, maxBuffer: 16 * 1024 * 1024 },
  );
  const found = [];
  for (const mode of ["11", "6"]) {
    const tsv = execFileSync(
      "tesseract",
      ["stdin", "stdout", "--psm", mode, "tsv"],
      { input: enlarged, encoding: "utf8" },
    );
    for (const line of tsv.split("\n")) {
      const r = line.split("\t");
      if (r[0] !== "5" || !r[11]) continue;
      const word = {
        label: r[11].toLowerCase().replace(/[^a-z]/g, ""),
        x: Math.round((+r[6] + r[8] / 2) / 2.5),
        y: Math.round((+r[7] + r[9] / 2) / 2.5),
      };
      if (
        !found.some(
          (w) =>
            w.label === word.label &&
            Math.abs(w.x - word.x) < 10 &&
            Math.abs(w.y - word.y) < 10,
        )
      )
        found.push(word);
    }
  }
  return found;
}
async function prompt(popup, approve) {
  isolatedDisplay();
  await popup.bringToFront();
  await popup
    .getByRole("button", { name: "Enable monitoring", exact: true })
    .click();
  await delay(1400);
  const found = words();
  const labels = found.map((w) => w.label);
  const required = [
    "nexus",
    "browser",
    "intelligence",
    "requested",
    "permissions",
    "websites",
  ];
  assert(
    required.every((label) => labels.includes(label)),
    "Expected NEXUS site permission request",
  );
  if (!approve) {
    execFileSync("xdotool", ["key", "Escape"]);
    await popup.getByText(/Permission denied/).waitFor();
    return;
  }
  const buttons = found.filter((w) => w.label === "allow");
  assert.equal(buttons.length, 1, "Expected one affirmative prompt button");
  const { x, y } = buttons[0];
  execFileSync("xdotool", ["mousemove", String(x), String(y), "click", "1"]);
}
async function check(popup, target, site, count) {
  const access = () => popup.evaluate(() => chrome.permissions.getAll());
  const off = async () => {
    const { permissions, origins } = await access();
    assert(!permissions.includes("webRequest"));
    assert(!origins.some((x) => x.includes("://*/") || x === "<all_urls>"));
  };
  await off();
  await prompt(popup, false);
  await off();
  await target.goto(site + "/denied");
  await delay(800);
  assert.equal(await count(), 0);
  const context = popup.context();
  const popupUrl = popup.url();
  const ready = context.waitForEvent("serviceworker", { timeout: 20000 });
  await prompt(popup, true);
  await ready;
  popup = await context.newPage();
  popup.setDefaultTimeout(8000);
  await popup.goto(popupUrl);
  await popup.getByText("Monitoring on", { exact: true }).waitFor();
  const grants = await access();
  assert(grants.permissions.includes("webRequest"));
  assert(
    grants.origins.includes("https://*/*") &&
      grants.origins.includes("http://*/*"),
  );
  const diagnostic = async () => {
    const sw = popup.context().serviceWorkers()[0];
    console.log(
      "Capture status",
      await sw?.evaluate(async () => ({
        api: !!chrome.webRequest,
        completed: chrome.webRequest?.onCompleted.hasListeners(),
        redirect: chrome.webRequest?.onBeforeRedirect.hasListeners(),
        ...(await chrome.storage.local.get([
          "enabled",
          "offline",
          "retry",
          "dropped",
        ])),
        pending: (await chrome.storage.local.get("queue")).queue?.length,
      })),
    );
  };
  await diagnostic();
  await target.bringToFront();
  await delay(1200);
  await target.goto(site + "/jump?private=true");
  for (let i = 0; i < 30 && (await count()) < 2; i++) await delay(250);
  await diagnostic();
  assert.equal(await count(), 2);
  await popup.bringToFront();
  await popup
    .getByRole("button", { name: "Disable monitoring", exact: true })
    .click();
  await popup.getByText("Monitoring off", { exact: true }).waitFor();
  await off();
  await target.goto(site + "/disabled");
  await delay(800);
  assert.equal(await count(), 2);
  console.log(
    "Unmodified extension permission denial, grant, navigation and removal passed",
  );
}
module.exports = { check, isolatedDisplay };
