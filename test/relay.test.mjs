// Relay Worker tests: feeds, brief/trivia from KV, the daily cron steps, method and asset handling.
import test from "node:test";
import assert from "node:assert/strict";
import worker,{parseFeed,route,daily} from "../worker/relay.js";

function kv(){var m=new Map();return {m:m,get:async function(k){return m.has(k)?m.get(k):null},put:async function(k,v){m.set(k,v)}}}
var xml="<rss><channel><item><title>Big &amp; bad</title><link>https://a.test/1</link><pubDate>"+new Date().toUTCString()+"</pubDate><description><![CDATA[<p>Hello</p>]]></description></item><item><title>No https</title><link>http://a.test/2</link><pubDate>"+new Date().toUTCString()+"</pubDate></item></channel></rss>";
var atom='<feed><entry><title>Atom one</title><link rel="alternate" href="https://b.test/1"/><updated>'+new Date().toISOString()+'</updated><summary>S</summary></entry></feed>';
globalThis.fetch=async function(u){u=String(u);if(/fail/.test(u))throw new Error("boom");if(/theregister/.test(u))return new Response(atom);return new Response(xml)};
function env(){return {KV:kv(),ASSETS:{fetch:async function(){return new Response("asset")}},AI:{run:async function(m,o){var p=o.messages[0].content;if(/trivia/.test(p))return {response:'[{"question":"Q","options":["a","b","c","d"],"answer":2,"explanation":"x"}]'};return {response:{title:"T",overview:"O",events:[{heading:"1",paragraphs:["p"],sources:[1]},{heading:"2",paragraphs:["p"]},{heading:"3",paragraphs:["p"]}]}}}}}}
function req(p,m){return new Request("https://app.test"+p,{method:m||"GET"})}

test("parseFeed reads RSS and Atom, drops non-https links",function(){
 var r=parseFeed(xml);assert.equal(r.length,1);assert.equal(r[0].title,"Big & bad");assert.equal(r[0].summary,"Hello");
 var a=parseFeed(atom);assert.equal(a[0].url,"https://b.test/1");
});
test("routes: feed, assets, bad input, methods, security headers",async function(){
 var e=env();
 var f=await route(req("/api/feed?i=0"),e),j=await f.json();
 assert.equal(j.name,"The Hacker News");assert.equal(j.items.length,1);
 assert.equal(f.headers.get("cache-control"),"public, max-age=900");
 assert.equal(f.headers.get("x-frame-options"),"DENY");
 assert.equal((await (await route(req("/api/feed?i=99"),e)).json()).error,"bad feed");
 assert.equal(await (await route(req("/index.html"),e)).text(),"asset");
 assert.equal((await route(req("/api/feed?i=0","POST"),e)).status,405);
 assert.deepEqual(await (await route(req("/api/brief"),e)).json(),{});
 assert.equal((await (await route(req("/api/nope"),e)).json()).error,"not found");
});
test("daily cron: headlines in 5 steps, then brief and trivia once a day",async function(){
 var e=env(),today=new Date().toISOString().slice(0,10);
 for(var m=0;m<25;m+=5)await daily(e,m);
 var hl=JSON.parse(e.KV.m.get("hl:"+today));assert.ok(hl.length>=1);
 await daily(e,25);
 var b=JSON.parse(e.KV.m.get("brief"));assert.equal(b.title,"T");assert.equal(b.links.length,1);
 await daily(e,30);
 var t=JSON.parse(e.KV.m.get("trivia"));assert.equal(t.qs[0].answer,2);
 var gen=b.generated;await daily(e,35);assert.equal(JSON.parse(e.KV.m.get("brief")).generated,gen);
 var r=await route(req("/api/trivia"),e);assert.equal((await r.json()).qs.length,1);
});
test("brief falls back to headlines when AI fails, errors are generic",async function(){
 var e=env();e.AI.run=async function(){throw new Error("no model")};
 for(var m=0;m<25;m+=5)await daily(e,m);
 await daily(e,25);
 var b=JSON.parse(e.KV.m.get("brief"));assert.ok(b.err);assert.ok(b.events.length>=1);
 var bad={KV:{get:async function(){throw new Error("secret detail")}}};
 var r=await worker.fetch(req("/api/brief"),bad);assert.match((await r.json()).error,/Something went wrong/);
});
test("error answers keep the security headers; rate limit answers 429 with Retry-After",async function(){
 var e=env();
 var r=await route(req("/api/brief","POST"),e);
 assert.equal(r.status,405);assert.equal(r.headers.get("allow"),"GET, HEAD");assert.equal(r.headers.get("x-content-type-options"),"nosniff");
 var ok=await route(req("/api/brief"),e);assert.match(ok.headers.get("content-security-policy"),/default-src 'none'/);
 e.RL={limit:async function(){return {success:false}}};
 var l=await route(req("/api/feed?i=0"),e);
 assert.equal(l.status,429);assert.equal(l.headers.get("retry-after"),"60");assert.equal(l.headers.get("x-frame-options"),"DENY");
 e.RL={limit:async function(){throw new Error("limiter down")}};
 assert.equal((await route(req("/api/feed?i=0"),e)).status,200);
});
test("no exception text ever reaches a visitor (feeds, brief, unexpected errors)",async function(){
 var SECRET="internal-detail-7f3a /srv/app.js:42",old=globalThis.fetch,oe=console.error;console.error=function(){};
 try{
  globalThis.fetch=async function(){throw new Error(SECRET)};
  var e=env();e.AI.run=async function(){throw new Error(SECRET)};
  var f=await (await route(req("/api/feed?i=16"),e)).text();
  assert.ok(f.indexOf("internal-detail")<0,"feed leaked: "+f);assert.match(f,/temporarily unavailable/);
  for(var m=0;m<30;m+=5)await daily(e,m);
  var b=await (await route(req("/api/brief"),e)).text();
  assert.ok(b.indexOf("internal-detail")<0,"brief leaked: "+b);
  var bad={KV:{get:async function(){throw new Error(SECRET)}}};
  var x=await (await worker.fetch(req("/api/trivia"),bad)).text();
  assert.ok(x.indexOf("internal-detail")<0,"error leaked: "+x);
 }finally{globalThis.fetch=old;console.error=oe}
});
