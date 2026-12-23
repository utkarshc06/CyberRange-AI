import { chromium } from "playwright-core";
import assert from "node:assert/strict";
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const page = await browser.newPage({
    viewport: { width: 1440, height: 950 },
  });
  const base = "http://127.0.0.1:" + process.argv[2];
  const errors = [];
  page.on("pageerror", (err) => errors.push(err.message));
  await page.route("**/*", (route) =>
    route
      .request()
      .url()
      .startsWith(base + "/")
      ? route.continue()
      : route.abort(),
  );
  page.setDefaultTimeout(6000);
  const capture = async (name) => {
    if (process.env.SOC_SCREENSHOT === "1" && process.argv[3] === "demo") {
      const health = await page.request.get(base + "/health");
      assert.equal((await health.json()).mode, "demo");
      if (name.endsWith("-desktop")) {
        await page.getByText(/DEMO MODE/).waitFor();
      }
      await page.mouse.move(0, 0);
      await page.screenshot({
        path: "frontend/screenshots/" + name + ".png",
        fullPage: true,
      });
    }
  };
  let release;
  const pending = new Promise((resolve) => {
    release = resolve;
  });
  await page.route(
    "**/dashboard?*",
    async (route) => {
      await pending;
      await route.continue();
    },
    { times: 1 },
  );
  await page.goto(base);
  await page.getByText(/Loading local evidence/).waitFor();
  release();
  const click = (name) =>
    page.getByRole("button", { name, exact: true }).click();
  await page.getByText("SOC-001 - SSH Brute Force", { exact: true }).waitFor();
  await capture("overview-desktop");
  await page.locator(".column.selected").focus();
  await page.keyboard.press("ArrowLeft");
  await page.getByLabel("Time range").selectOption("168");
  await page.getByText(/Daily/).waitFor();
  await page.getByLabel("Time range").selectOption("720");
  await page.locator(".column").nth(29).waitFor();
  await page.getByLabel("Time range").selectOption("24");
  await page.getByText(/Hourly/).waitFor();
  if (process.argv[3] === "demo") {
    await page.getByText(/DEMO MODE/).waitFor();
    await page.getByText("Synthetic sample").waitFor();
  }
  await click("Infrastructure");
  await page.getByText("Lab topology").waitFor();
  await capture("infrastructure-desktop");
  await page.getByText("Collection diagnostics").waitFor();
  if (process.argv[3] !== "demo") {
    await page.getByLabel("Trend source").selectOption("linux");
    await page.getByText(/Two successful counts/).waitFor();
  }
  await click("MITRE ATT&CK");
  await page.getByText("T1110.001").waitFor();
  await capture("attack-desktop");
  await page.locator(".technique button").first().click();
  await page.getByText("Evidence timeline").waitFor();
  await click("AI settings");
  await page.getByText("Deterministic fallback").waitFor();
  await capture("settings-desktop");
  if (process.argv[3] !== "demo") {
    await page.route(
      "**/ai/status",
      (route) =>
        route.fulfill({
          json: {
            provider: "ollama",
            model: "offline-test",
            availability: "Unchecked",
          },
        }),
      { times: 1 },
    );
    await page.route(
      "**/ai/ollama-status",
      (route) =>
        route.fulfill({
          json: {
            provider: "ollama",
            model: "offline-test",
            availability: "Model installed",
          },
        }),
      { times: 1 },
    );
    await click("Refresh");
    await click("Check local model");
    await page.getByText("Model installed").waitFor();
  }
  await click("Overview");
  await click("#1");
  await page
    .getByLabel("Incident status", { exact: true })
    .selectOption("Investigating");
  await page.getByLabel("Analyst note").fill("Review synthetic sample");
  await click("Save review");
  await page.getByText("Review saved locally.").waitFor();
  await capture("risk-desktop");
  await click("Analyze incident");
  await page.getByText("Deterministic", { exact: true }).waitFor();
  await capture("investigation-desktop");
  const dl = page.waitForEvent("download");
  await page.getByRole("link", { name: "Report" }).click();
  assert.equal((await dl).suggestedFilename(), "incident-1.txt");
  await click("Ask Copilot");
  await click("Why this risk score?");
  await page.getByText(/contributing factors/).waitFor();
  await capture("copilot-desktop");
  await click("Incidents");
  await capture("queue-desktop");
  await page.getByLabel("Search rule or ID").fill("#1");
  await page.getByLabel("Incident status filter").selectOption("Investigating");
  await page.getByLabel("Minimum risk score").fill("100");
  await page.getByText("No matching incidents").waitFor();
  await click("Reset");
  await page.getByLabel("Severity", { exact: true }).selectOption("Critical");
  await click("Reset");
  await click("Detection rules");
  await page.getByText("Reviewed detection catalog").waitFor();
  await capture("rules-desktop");
  await page.getByLabel("Validation status").selectOption("Live verified");
  await page.getByText("SOC-006 - System Discovery").waitFor();
  await page.getByText("SOC-003 - Suspicious PowerShell").waitFor();
  await page.getByText("SOC-007 - Custom Suricata Alert").waitFor();
  assert.equal(await page.locator(".catalog section").count(), 3);
  await page.getByLabel("Required source").selectOption("Linux sshd");
  await page.getByText(/No rules match/).waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  await click("Navigation");
  await click("Overview");
  await page.getByText("Incident activity").waitFor();
  await capture("overview-mobile");
  await click("Navigation");
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Navigation" }).waitFor();
  for (const name of [
    "Incidents",
    "Detection rules",
    "SOC Copilot",
    "Infrastructure",
    "MITRE ATT&CK",
    "AI settings",
    "Overview",
  ]) {
    await click("Navigation");
    await click(name);
    await page.locator("h1").waitFor();
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
      name + " overflow",
    );
    if (name === "Incidents") {
      await capture("queue-mobile");
      await click("#1");
      await page.getByText("Evidence timeline").waitFor();
      await capture("investigation-mobile");
      await click("Back to queue");
    }
  }
  await page.setViewportSize({ width: 320, height: 720 });
  assert(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
    "narrow overflow",
  );
  await page.setViewportSize({ width: 390, height: 844 });
  await page.route(
    "**/dashboard?*",
    (route) => route.fulfill({ status: 503, body: "" }),
    { times: 1 },
  );
  await click("Refresh");
  await page.getByText(/Showing previous snapshot/).waitFor();
  await capture("failure-mobile");
  assert(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  );
  await page.route("**/dashboard?*", async (route) => {
    const res = await route.fetch();
    await route.fulfill({
      response: res,
      json: { ...(await res.json()), items: [] },
    });
  });
  await click("Refresh");
  await page
    .getByText("No incidents in this period", { exact: true })
    .waitFor();
  await capture("empty-mobile");
  assert.deepEqual(errors, []);
  console.log("Dashboard smoke passed");
} finally {
  await browser.close();
}
