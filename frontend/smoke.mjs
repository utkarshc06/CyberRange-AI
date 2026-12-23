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
  await page.goto(base);
  const click = (name) =>
    page.getByRole("button", { name, exact: true }).click();
  await page.getByText("SOC-001 - SSH Brute Force", { exact: true }).waitFor();
  if (process.env.SOC_SCREENSHOT === "1")
    await page.screenshot({
      path: "frontend/dashboard-smoke.png",
      fullPage: true,
    });
  if(process.argv[3]==="demo"){
    await page.getByText(/DEMO MODE/).waitFor();
    await page.getByText("Synthetic sample").waitFor();
  }
  await click("Infrastructure");
  await page.getByText("Lab topology").waitFor();
  await page.getByText("Collection diagnostics").waitFor();
  if (process.argv[3]!=="demo") {
    await page.getByLabel("Trend source").selectOption("linux");
    await page.getByText(/Two successful counts/).waitFor();
  }
  await click("MITRE ATT&CK");
  await page.getByText("T1110.001").waitFor();
  await click("AI settings");
  await page.getByText("Deterministic fallback").waitFor();
  await click("Overview");
  await click("#1");
  await page.getByLabel("Incident status", {exact:true}).selectOption("Investigating");
  await page.getByLabel("Analyst note").fill("Review synthetic sample");
  await click("Save review");
  await page.getByText("Review saved locally.").waitFor();
  await click("Analyze incident");
  await page.getByText("Deterministic", { exact: true }).waitFor();
  await click("Ask Copilot");
  await click("Why this risk score?");
  await page.getByText(/contributing factors/).waitFor();
  await click("Incidents");
  await page.getByLabel("Search rule or ID").fill("#1");
  await page.getByLabel("Incident status filter").selectOption("Investigating");
  await page.getByLabel("Minimum risk score").fill("100");
  await page.getByText("No matching incidents").waitFor();
  await click("Reset");
  await page.getByLabel("Severity",{exact:true}).selectOption("Critical");
  await click("Reset");
  await click("Detection rules");
  await page.getByText("Reviewed detection catalog").waitFor();
  await page.getByLabel("Validation status").selectOption("Live verified");
  await page.getByText("SOC-006 - System Discovery").waitFor();
  assert.equal(await page.locator(".catalog section").count(),1);
  await page.getByLabel("Required source").selectOption("Linux sshd");
  await page.getByText(/No rules match/).waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  await click("Navigation");
  await click("Overview");
  await page.getByText("Incident activity").waitFor();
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
  assert.deepEqual(errors, []);
  console.log("Dashboard smoke passed");
} finally {
  await browser.close();
}


