// Browser test of the netbirdbuddy dashboard (test peer "wiki" behind the docker shim)
import { chromium } from "playwright";

const B = "http://127.0.0.1:17979";
const OUT = process.argv[2];
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
const problems = [];
page.on("console", (m) => m.type() === "error" && problems.push(`console: ${m.text()}`));
page.on("pageerror", (e) => problems.push(`pageerror: ${e.message}`));
page.on("response", (r) => r.status() >= 400 && problems.push(`${r.status()} ${r.request().method()} ${r.url()}`));

let n = 0;
const shot = async (name) => {
  n += 1;
  await page.screenshot({ path: `${OUT}/${String(n).padStart(2, "0")}-${name}.png`, fullPage: false });
};
const step = (t) => console.log(`--- ${t}`);
const dlg = () => page.locator("dialog[open]");
const closeDlg = async () => {
  await dlg().getByRole("button", { name: "Close", exact: true }).first().click();
  await page.waitForTimeout(300);
};
const card = () => page.locator("article.peer").first();
const open = async (label) => {
  await card().getByRole("button", { name: label, exact: true }).click();
  await dlg().waitFor();
  await page.waitForTimeout(1500);
};

step("overview");
await page.goto(B);
await page.locator("article.peer").first().waitFor({ timeout: 20000 });
await page.waitForTimeout(1500);
await shot("overview");

step("certificate wizard");
await open("Certificate");
await shot("cert-1-status");
await dlg().getByRole("button", { name: "Next" }).click();
await page.waitForTimeout(500);
await shot("cert-2-provider");
await dlg().getByRole("button", { name: "Next" }).click();
// manual: straight to the DNS check (no access data)
await dlg().locator("ul.findings").waitFor({ timeout: 60000 });
await shot("cert-4-dnscheck");
const next = dlg().getByRole("button", { name: "Next" });
console.log("dns check: Next enabled =", await next.isEnabled());
await closeDlg();

step("settings");
await open("Settings");
await shot("settings-form");
const keep = dlg().locator("fieldset", { hasText: "Request log" }).locator("input[type=number]").first();
const apply = dlg().getByRole("button", { name: "Apply" });
const was = Number(await keep.inputValue());
const want = String(was === 21 ? 30 : 21);
console.log("apply disabled before check =", await apply.isDisabled());
await keep.fill("0");
await dlg().getByRole("button", { name: "Check changes" }).click();
await page.waitForTimeout(1500);
await dlg().locator(".preview").scrollIntoViewIfNeeded();
await shot("settings-invalid");
console.log("invalid preview:", (await dlg().locator(".preview").innerText()).slice(0, 200));
await keep.fill(want);
await dlg().getByRole("button", { name: "Check changes" }).click();
await page.waitForTimeout(1500);
await dlg().locator(".preview").scrollIntoViewIfNeeded();
await shot("settings-preview");
console.log("preview:", (await dlg().locator(".preview").innerText()).replace(/\s+/g, " ").slice(0, 300));
console.log("apply enabled after check =", await apply.isEnabled());
await keep.fill("23");
console.log("apply disabled after edit =", await apply.isDisabled());
await keep.fill(want);
await dlg().getByRole("button", { name: "Check changes" }).click();
await page.waitForTimeout(1500);
await apply.click();
await page.waitForTimeout(1000);
// the job ends after the CrowdSec web UI timeout of the test setup (no web UI here)
await dlg().waitFor({ state: "detached", timeout: 240000 }).catch(() => problems.push("settings dialog did not close"));
await page.waitForTimeout(1000);
await shot("settings-applied");

step("requests");
await open("Requests");
await shot("requests");
await dlg().locator("table tbody tr.click").first().click().catch(() => problems.push("no request row"));
await page.waitForTimeout(500);
await shot("requests-detail");
await closeDlg();

for (const b of ["Security", "Updates", "Access"]) {
  step(b);
  await open(b);
  await page.waitForTimeout(b === "Updates" ? 3000 : 1000);
  await shot(b.toLowerCase());
  await closeDlg();
}

step("jobs");
await page.locator("section.jobs").scrollIntoViewIfNeeded();
await shot("jobs");

console.log("--- problems");
console.log(problems.length ? problems.join("\n") : "none");
await browser.close();
