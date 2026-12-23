// Explicit, read-only browser verification of operator-confirmed SOC-006 evidence.
import { chromium } from "playwright-core";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const id = Number(process.argv[2]);
if (!Number.isSafeInteger(id) || id < 1) throw Error("Expected a local incident ID");
const base = "http://127.0.0.1:8765";
const browser = await chromium.launch({channel:"chrome", headless:true});
try {
  const page = await browser.newPage({acceptDownloads:true});
  page.setDefaultTimeout(8000);
  await page.route("**/*",route=>route.request().url().startsWith(base+"/") ?
    route.continue() : route.abort());
  const get = async path => {
    const res = await page.request.get(base+path,{maxRedirects:0});
    assert.equal(res.status(),200);
    return res.json();
  };
  const board = await get("/dashboard");
  assert.equal(board.mode,"live");
  const item = board.items.find(x=>x.id===id);
  assert(item && item.origin==="direct" && item.rule==="SOC-006 - System Discovery");
  const url = "/incidents/"+id;
  const detail = await get(url+"/detail");
  const timeline = await get(url+"/timeline?limit=200");
  const risk = detail.risk;
  assert.equal(risk.score,item.score);
  assert.equal(risk.score,Object.values(risk.factors).reduce((sum,f)=>sum+f.points,0));
  assert.equal(timeline.length,detail.observed.length);
  assert(timeline.every(e=>e.authorized_lab && e.record_id && e.sysmon_event_id===1));
  assert.equal(new Set(timeline.map(e=>e.key)).size,timeline.length);
  assert.equal(new Set(timeline.map(e=>e.host)).size,1);
  assert.equal(new Set(timeline.map(e=>e.kind)).size,3);
  assert(timeline.at(-1).ts-timeline[0].ts<300);
  await page.goto(base);
  const click=name=>page.getByRole("button",{name,exact:true}).click();
  await click("Incidents");
  await click("#"+id);
  await page.getByText("Risk · "+risk.level+" "+risk.score,{exact:true}).waitFor();
  await page.getByText("Evidence timeline",{exact:true}).waitFor();
  await page.getByText(/Authorized lab validation\. No confirmed compromise/).waitFor();
  for(const t of ["T1082","T1033"]){
    assert(item.techniques.includes(t));
    await page.getByText(new RegExp("^"+t+" ")).waitFor();
  }
  for(const e of timeline) await page.getByText(e.key,{exact:false}).waitFor();
  const pending = page.waitForEvent("download");
  await page.getByRole("link",{name:"Report",exact:true}).click();
  const download = await pending;
  assert.equal(download.suggestedFilename(),"incident-"+id+".txt");
  const report = await readFile(await download.path(),"utf8");
  assert(report.includes("Authorized lab validation") && report.includes("T1033") && report.includes("T1082"));
  assert(timeline.every(e=>report.includes(e.key) && report.includes(e.record_id)));
  console.log("Verified live dashboard, timeline and download", {id,score:risk.score,
    points:Object.fromEntries(Object.entries(risk.factors).map(([k,v])=>[k,v.points])),
    observations:timeline.length,records:new Set(timeline.map(e=>e.record_id)).size,
    techniques:item.techniques,report:download.suggestedFilename()});
} finally {
  await browser.close();
}
