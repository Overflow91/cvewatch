// Data layer tests: every tab's request answered from mocked public APIs.
import test from "node:test";
import assert from "node:assert/strict";
import {NOW,CVES,fetchMock,calls,fail} from "./mock.mjs";
globalThis.fetch=fetchMock;
var data=await import("../public/data.js");
data.cfg.now=function(){return NOW};data.cfg.relay="http://relay.test";data.cfg.nvdWindow=1;
var api=data.api,D=864e5;
function newestIds(filter){var e=NOW-NOW%6e5+6e5,s=e-183*D;return CVES.filter(function(c){return c.pubMs>=s&&c.pubMs<=e&&(!filter||filter(c))}).sort(function(a,b){return b.pubMs-a.pubMs}).map(function(c){return c.id})}

test("All CVEs: newest first across the whole 6-month window",async function(){
 var all=newestIds();
 var p1=await api("/api/cves?page=1");
 assert.equal(p1.total,all.length);
 assert.deepEqual(p1.rows.map(function(r){return r.id}),all.slice(0,25));
 // the page that straddles the 120-day boundary between the two NVD ranges
 var inFirst=CVES.filter(function(c){var e=NOW-NOW%6e5+6e5;return c.pubMs>e-120*D&&c.pubMs<=e}).length,pg=Math.floor(inFirst/25)+1;
 var px=await api("/api/cves?page="+pg);
 assert.deepEqual(px.rows.map(function(r){return r.id}),all.slice((pg-1)*25,pg*25));
 var last=Math.ceil(all.length/25),pl=await api("/api/cves?page="+last);
 assert.deepEqual(pl.rows.map(function(r){return r.id}),all.slice((last-1)*25));
 assert.equal(pl.more,false);
 assert.equal(p1.rows[0].severity!==undefined&&typeof p1.rows[0].title,"string");
});
test("All CVEs: severity, exploited, keyword, score and CVE ID",async function(){
 var c=await api("/api/cves?sev=Critical");
 assert.equal(c.total,newestIds(function(x){return x.sev==="CRITICAL"}).length);
 assert.ok(c.rows.every(function(r){return r.severity==="Critical"}));
 var k=await api("/api/cves?kev=1");
 assert.ok(k.total>0&&k.rows.every(function(r){return r.kev}));
 var w=await api("/api/cves?q=fortios");
 assert.equal(w.total,newestIds(function(x){return /FortiOS/.test(x.cve.descriptions[0].value)}).length);
 assert.ok(w.rows.every(function(r){return /FortiOS/.test(r.description)}));
 var s=await api("/api/cves?q=%3E%3D7");
 assert.match(s.note,/High/);
 var id=await api("/api/cves?q=CVE-2026-10005");
 assert.equal(id.rows.length,1);assert.equal(id.rows[0].id,"CVE-2026-10005");
 var so=await api("/api/cves?sort=sev");
 for(var i=1;i<so.rows.length;i++)assert.ok(so.rows[i-1].sevIdx<=so.rows[i].sevIdx);
});
test("New (48h) and Overview",async function(){
 var n=await api("/api/new");
 assert.ok(n.total>0&&n.rows.length===n.total);
 assert.ok(n.rows.every(function(r){return NOW-Date.parse(r.published)<=2*D+36e5}));
 var o=await api("/api/overview");
 assert.ok(o.last24.reduce(function(s,x){return s+x.c},0)>0);
 assert.ok(o.kevLatest.length===6&&o.kevNew7>=0);
 assert.equal(o.brief.title,"Brief");
 assert.ok(o.news.length>0&&o.news[0].published);
 assert.ok(o.epssTop.length>0);
});
test("Watchlist merges terms newest first, and the 7-day count only uses cached results",async function(){
 await data.refresh();
 var w7=await api("/api/watch?days=7&t=fortios");
 assert.equal(w7.total,null);
 var w=await api("/api/watch?t=fortios|windows");
 var exp=newestIds(function(x){return /FortiOS|Windows/.test(x.cve.descriptions[0].value)});
 assert.equal(w.total,exp.length);
 assert.deepEqual(w.rows.map(function(r){return r.id}),exp.slice(0,25));
 var w7b=await api("/api/watch?days=7&t=fortios");
 assert.ok(w7b.total>0&&w7b.total<exp.length);
});
test("Exploited: KEV list, ransomware filter, EPSS scores and top list with titles",async function(){
 var k=await api("/api/kev?q=vendor1");
 assert.ok(k.rows.length>0&&k.meta.count>0);
 var r=await api("/api/kev?ransom=1");
 assert.ok(r.rows.every(function(x){return x.ransom===1}));
 var e=await api("/api/epss?ids=CVE-2026-10000,CVE-2026-10001");
 assert.ok(e["CVE-2026-10000"].e>0);
 var t=await api("/api/epsstop");
 assert.equal(t.year,2026);
 var acme=t.items.filter(function(x){return x.id==="CVE-2026-99999"})[0];
 assert.match(acme.cve.title,/Remote code execution in Acme Widget Server/);
 assert.ok(t.items.filter(function(x){return x.id==="CVE-2026-10000"})[0].kev);
});
test("CVE detail: NVD record with OSV packages, CVE.org fallback, not found",async function(){
 var c=await api("/api/cve/CVE-2026-10000");
 assert.equal(c.id,"CVE-2026-10000");assert.ok(c.kev&&c.kevInfo);assert.ok(c.refs.length);
 var o=await api("/api/cve/CVE-2026-55555");
 assert.equal(o.source,"CVE.org");assert.equal(o.severity,"High");assert.match(o.affected,/Gizmo/);
 var nf=await api("/api/cve/CVE-2026-77777");
 assert.equal(nf.error,"not found");
});
test("Packages, breaches and trivia",async function(){
 var p=await api("/api/packages?eco=npm&name=lodash");
 assert.equal(p.rows[0].cve,"CVE-2020-8203");assert.deepEqual(p.rows[0].fixed,["4.17.19"]);assert.equal(p.rows[0].severity,"High");
 var none=await api("/api/packages?eco=npm&name=nothing-here");assert.equal(none.total,0);
 var bad=await api("/api/packages?eco=Nope&name=x");assert.equal(bad.total,0);
 var b=await api("/api/breaches");
 assert.equal(b.total,1);assert.equal(b.rows[0].descr,"Acme & friends");assert.equal(b.last30.n,1);
 var t=await api("/api/trivia");assert.equal(t.qs.length,1);
});
test("News: regular feeds plus at most 5 regional articles, filtered like the website",async function(){
 var n=await api("/api/news");
 var regional=n.filter(function(x){return /SecurityBrief|Australian Cyber|iTnews|Guardian/.test(x.source)});
 assert.ok(regional.length>0&&regional.length<=5);
 assert.ok(!n.some(function(x){return /Election poll/.test(x.title)&&/iTnews|Guardian/.test(x.source)}));
 assert.ok(n.every(function(x){return !("regional" in x)}));
 var s=await api("/api/sources");
 assert.equal(s.feeds.length,15);assert.equal(s.status.CISA.err,"HTTP 520");
 var q=await api("/api/news?q=story%201");assert.ok(q.every(function(x){return /story 1/i.test(x.title+x.summary)}));
});
test("Trends: counts weeks in the background, then shows them",async function(){
 await data.refresh();
 var t=await api("/api/trends");
 assert.ok(t.pending>0);assert.ok(t.types.length>0);
 for(var i=0;i<200&&t.pending;i++){await new Promise(function(r){setTimeout(r,20)});t=await api("/api/trends")}
 assert.equal(t.pending,0);assert.equal(t.weeks.length,4);
 var wk=t.weeks[0],ws=wk.w*1000,exp=CVES.filter(function(c){return c.pubMs>=ws&&c.pubMs<=ws+7*D});
 assert.equal(wk.c.reduce(function(a,b){return a+b},0),exp.length);
 assert.equal(wk.c[0],exp.filter(function(c){return c.sev==="CRITICAL"}).length);
 assert.ok(t.kev.length>0);
});
test("Offline: a failed refresh falls back to the last saved answer",async function(){
 var before=await api("/api/kev");
 fail["raw.githubusercontent.com"]=1;
 data.cfg.now=function(){return NOW+7*36e5};
 var after=await api("/api/kev");
 assert.equal(after.total,before.total);assert.ok(data.status.stale);
 delete fail["raw.githubusercontent.com"];data.cfg.now=function(){return NOW};
});
test("NVD rate limit: never more than 5 requests in any 30-second window",async function(){
 data.cfg.nvdWindow=400;await data.refresh();calls.length=0;
 await Promise.all([api("/api/watch?t=apache"),api("/api/watch?t=ivanti"),api("/api/cves?q=apache&page=2"),api("/api/cves?q=ivanti&page=3")]);
 var ts=calls.filter(function(c){return /nvd/.test(c.url)}).map(function(c){return c.t});
 assert.ok(ts.length>5);
 for(var i=5;i<ts.length;i++)assert.ok(ts[i]-ts[i-5]>=395,"6 requests within one window");
 data.cfg.nvdWindow=1;
});
test("same request at the same time is loaded once",async function(){
 await data.refresh();
 var before=calls.length;
 await Promise.all([api("/api/cve/CVE-2026-10777"),api("/api/cve/CVE-2026-10777"),api("/api/cve/CVE-2026-10777")]);
 var nvdCalls=calls.slice(before).filter(function(u){return /cveId=CVE-2026-10777/.test(u.url)});
 assert.equal(nvdCalls.length,1,"NVD asked "+nvdCalls.length+" times");
});
