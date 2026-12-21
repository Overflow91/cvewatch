// CVE Watch app relay (Cloudflare Workers free plan). It stores no CVEs.
// The app calls NVD, CISA KEV, EPSS, OSV, CVE.org and Have I Been Pwned directly from the device.
// This Worker only does what a browser can't:
//   GET /api/feed?i=N  one news feed, fetched and parsed (RSS/Atom sites block browser requests)
//   GET /api/brief     today's AI brief (Workers AI), made once a day and kept in KV
//   GET /api/trivia    today's 5 trivia questions, same
// Everything else is the app's static files (served by Workers static assets, headers in public/_headers).
// Ported from the cve-watch-live Worker: feed parser, regional feeds, AI prompts and security headers.

var D=864e5;
var UA={"User-Agent":"Mozilla/5.0 (compatible; CVEWatch/2.0)"};
var FEEDS=[["The Hacker News","https://feeds.feedburner.com/TheHackersNews"],["Krebs on Security","https://krebsonsecurity.com/feed/"],["SecurityWeek","https://www.securityweek.com/feed/"],["CISA","https://www.cisa.gov/cybersecurity-advisories/all.xml"],["The Record","https://therecord.media/feed/"],["Dark Reading","https://www.darkreading.com/rss.xml"],["SANS ISC","https://isc.sans.edu/rssfeed_full.xml"],["Help Net Security","https://www.helpnetsecurity.com/feed/"],["Security Affairs","https://securityaffairs.com/feed"],["Infosecurity Magazine","https://www.infosecurity-magazine.com/rss/news/"],["CyberScoop","https://cyberscoop.com/feed/"],["The Register","https://www.theregister.com/security/headlines.atom"],["NCSC UK","https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml"],["Schneier on Security","https://www.schneier.com/feed/atom/"],["Graham Cluley","https://grahamcluley.com/feed/"],
 ["SecurityBrief Australia","https://securitybrief.com.au/feed"],["Australian Cyber Security Magazine","https://australiancybersecuritymagazine.com.au/feed/"],["iTnews","https://www.itnews.com.au/RSS/rss.ashx"],["The Guardian","https://www.theguardian.com/australia-news/rss"]];
var SECH={"X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","X-Frame-Options":"DENY","Permissions-Policy":"camera=(), microphone=(), geolocation=()","Strict-Transport-Security":"max-age=31536000","Cross-Origin-Opener-Policy":"same-origin","Cross-Origin-Resource-Policy":"same-origin","Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'"};

// ---- feed parsing (RSS and Atom)
function tg(s,t){var m=s.match(new RegExp("<"+t+"(?:\\s[^>]*)?>([\\s\\S]*?)</"+t+">"));return m?m[1]:""}
function cl(s){return s.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g,"$1").replace(/<[^>]+>/g," ").replace(/&lt;/g,"<").replace(/&gt;/g,">").replace(/&quot;/g,'"').replace(/&#(\d+);/g,function(a,n){return String.fromCharCode(+n)}).replace(/&#x([0-9a-f]+);/gi,function(a,n){return String.fromCharCode(parseInt(n,16))}).replace(/&apos;/g,"'").replace(/&nbsp;/g," ").replace(/&amp;/g,"&").replace(/<[^>]+>/g," ").replace(/\s+/g," ").trim()}
export function parseFeed(xml){
 xml=xml.slice(0,400000);
 var atom=false,items=xml.match(/<item[\s>][\s\S]*?<\/item>/g);
 if(!items||!items.length){items=xml.match(/<entry[\s>][\s\S]*?<\/entry>/g)||[];atom=true}
 return items.slice(0,20).map(function(it){
  var link="";
  if(atom){var ls=it.match(/<link\b[^>]*>/g)||[];ls.forEach(function(l){var h=l.match(/href="([^"]+)"/);if(h&&(!link||/rel="alternate"/.test(l)))link=h[1]})}
  else link=cl(tg(it,"link"))||cl(tg(it,"guid"));
  var dt=cl(tg(it,"pubDate")||tg(it,"dc:date")||tg(it,"published")||tg(it,"updated"));
  return {title:cl(tg(it,"title")).slice(0,200),url:link.replace(/&amp;/g,"&"),pub:Math.floor(Date.parse(dt)/1000)||0,summary:cl(tg(it,"description")||tg(it,"summary")||tg(it,"content")).slice(0,600),src:cl(tg(it,"source")).slice(0,60)};
 }).filter(function(n){return n.title&&/^https:\/\//.test(n.url)&&n.pub});
}
var FC=new Map();
async function feed(i){
 var c=FC.get(i);if(c&&Date.now()-c.t<15*6e4)return c.v;
 var f=FEEDS[i],v;
 try{var r=await fetch(f[1],{headers:UA});if(!r.ok)throw new Error("HTTP "+r.status);v={name:f[0],items:parseFeed(await r.text())}}
 catch(e){console.error("feed "+i+" failed:",e);v={name:f[0],items:[],err:"Feed temporarily unavailable"}}
 FC.set(i,{v:v,t:Date.now()});return v;
}

// ---- AI brief and trivia, made once a day by the cron and kept in KV
var AIM={json:[["@cf/mistralai/mistral-small-3.1-24b-instruct",1],["@cf/meta/llama-3.3-70b-instruct-fp8-fast",0],["@cf/meta/llama-4-scout-17b-16e-instruct",1]],text:[["@cf/meta/llama-3.3-70b-instruct-fp8-fast",0],["@cf/mistralai/mistral-small-3.1-24b-instruct",0],["@cf/meta/llama-4-scout-17b-16e-instruct",0]]};
async function ai(env,prompt,schema,ok){
 var list=schema?AIM.json:AIM.text,errs=[];
 for(var i=0;i<list.length;i++){var m=list[i][0],jm=list[i][1];try{
  var o={messages:[{role:"user",content:schema&&!jm?prompt+"\n\nReturn ONLY a JSON object matching this JSON schema: "+JSON.stringify(schema):prompt}],max_tokens:3000};
  if(schema&&jm)o.response_format={type:"json_schema",json_schema:schema};
  var r=await env.AI.run(m,o),v=r.response;
  if(!schema)return typeof v==="string"?v:JSON.stringify(v);
  var j=typeof v==="string"?jx(v,"{","}"):v;
  if(ok&&!ok(j))throw new Error("unexpected shape");
  return j;
 }catch(e){errs.push(m.split("/").pop()+": "+String(e&&e.message||e).slice(0,80))}}
 throw new Error(errs.join("; "));
}
function jx(t,a,b){var i=t.indexOf(a),k=t.lastIndexOf(b);if(i<0||k<i)throw new Error("no JSON");return JSON.parse(t.slice(i,k+1))}
function lk(n){return {title:n.title+" ("+n.source+")",url:n.url}}
async function kget(env,k){var v=await env.KV.get(k);return v?JSON.parse(v):null}
async function kput(env,k,v,ttl){await env.KV.put(k,JSON.stringify(v),ttl?{expirationTtl:ttl}:undefined)}
function day(ms){return new Date(ms).toISOString().slice(0,10)}
// Headlines for the brief, gathered 3 feeds per cron run so each run stays inside the free CPU limit.
async function gather(env,step){
 var d=day(Date.now()),k="hl:"+d,have=(await kget(env,k))||[],cut=Math.floor(Date.now()/1000)-3*86400;
 var ids=[];for(var i=step*3;i<Math.min(15,step*3+3);i++)ids.push(i);
 // The 3 feeds are fetched in parallel: same CPU, a third of the wall time.
 (await Promise.all(ids.map(feed))).forEach(function(f){f.items.forEach(function(n){if(n.pub>=cut)have.push({url:n.url,title:n.title,source:f.name,pub:n.pub,summary:(n.summary||"").slice(0,240)})})});
 var seen={};have=have.filter(function(n){if(seen[n.url])return false;seen[n.url]=1;return true}).sort(function(a,b){return b.pub-a.pub}).slice(0,80);
 await kput(env,k,have,3*86400);
}
var BRIEF_SCHEMA={type:"object",properties:{title:{type:"string"},overview:{type:"string"},events:{type:"array",items:{type:"object",properties:{heading:{type:"string"},paragraphs:{type:"array",items:{type:"string"}},sources:{type:"array",items:{type:"integer"}}},required:["heading","paragraphs"]}}},required:["title","overview","events"]};
export async function makeBrief(env){
 var all=(await kget(env,"hl:"+day(Date.now())))||[],cut=Math.floor(Date.now()/1000)-86400,hrs=24;
 var items=all.filter(function(n){return n.pub>=cut}).slice(0,30);
 if(items.length<12){hrs=72;items=all.slice(0,30)}
 if(!items.length)return;
 var list=items.map(function(n,i){return (i+1)+". "+n.title+" ("+n.source+"): "+(n.summary||"")}).join("\n"),out;
 try{
  var j=await ai(env,"You are a cyber security analyst. Using ONLY the numbered news items below (from the last "+hrs+" hours), write a daily briefing of about 600-800 words: a title, a 3-4 sentence overview, and 5-7 events ordered by importance. Each event has a heading, 1-3 paragraphs (what happened, who is affected, why it matters) and the item numbers it is based on in sources. Do not invent facts.\n\n"+list,BRIEF_SCHEMA,function(j){return j&&j.overview&&Array.isArray(j.events)&&j.events.length>=3&&j.events.every(function(e){return e&&e.heading&&Array.isArray(e.paragraphs)})});
  var used={};j.events.forEach(function(e){(e.sources||[]).forEach(function(n){used[n]=1})});
  var links=items.filter(function(n,i){return used[i+1]}).map(lk);if(!links.length)links=items.slice(0,10).map(lk);
  out={title:j.title||"Daily cyber security brief",overview:j.overview,events:j.events.slice(0,8),links:links,generated:Date.now(),hours:hrs};
 }catch(e){
  out={title:"Daily cyber security brief",overview:"The AI summary could not be generated, so these are the top headlines instead.",events:items.slice(0,7).map(function(n){return {heading:n.title,paragraphs:[n.summary||n.source]}}),links:items.slice(0,10).map(lk),generated:Date.now(),hours:hrs,err:"AI summary unavailable"};console.error("brief AI failed:",e);
 }
 await kput(env,"brief",out);
}
export async function makeTrivia(env){
 var hist=(await kget(env,"thist"))||[];
 var t=await ai(env,"Create 5 NEW multiple-choice trivia questions on cybersecurity and networking (mix protocols, attacks, defences, cryptography and network fundamentals; mixed difficulty). Return ONLY a JSON array of 5 objects: {\"question\":\"\",\"options\":[\"\",\"\",\"\",\"\"],\"answer\":index 0-3 of the correct option,\"explanation\":\"one or two sentences\"}. Exactly one option is correct; vary the position of the correct answer. Do not repeat: "+JSON.stringify(hist.slice(-30)));
 var qs=jx(t,"[","]").filter(function(q){return q&&q.question&&Array.isArray(q.options)&&q.options.length>=2&&Number.isInteger(q.answer)&&q.options[q.answer]!==undefined}).slice(0,5);
 if(!qs.length)throw new Error("trivia generation returned nothing usable");
 await kput(env,"trivia",{qs:qs,at:Date.now()});
 await kput(env,"thist",hist.concat(qs.map(function(q){return q.question})).slice(-40));
}
// Cron "*/5 0 * * *": 12 runs between 00:00 and 00:55 UTC, one small job each.
export async function daily(env,minute){
 var step=Math.floor(minute/5);
 if(step<5)return gather(env,step);
 var today=day(Date.now());
 if(step===5||step===7||step===9){var b=await kget(env,"brief");if(!b||day(b.generated)!==today)return makeBrief(env)}
 if(step===6||step===8||step===10){var t=await kget(env,"trivia");if(!t||day(t.at)!==today)return makeTrivia(env)}
}

// ---- HTTP
// Rule: nothing a visitor can fetch may contain exception text (e.message, stacks, upstream errors).
// Log details with console.error and return a fixed, generic message. test/relay.test.mjs checks this.
function J(o,age,status,extra){var h=Object.assign({"content-type":"application/json; charset=utf-8","cache-control":age?"public, max-age="+age:"no-store"},SECH,extra);return new Response(JSON.stringify(o),{status:status||200,headers:h})}
export async function route(req,env){
 var u=new URL(req.url),path=u.pathname;
 if(req.method!=="GET"&&req.method!=="HEAD")return J({error:"Method not allowed"},0,405,{"Allow":"GET, HEAD"});
 if(path.indexOf("/api/")!==0)return env.ASSETS.fetch(req);
 if(env.RL){try{var rl=await env.RL.limit({key:req.headers.get("cf-connecting-ip")||"anon"});if(!rl.success)return J({error:"Too many requests. Please wait a minute and try again."},0,429,{"Retry-After":"60"})}catch(e){}}
 if(path==="/api/feed"){var i=parseInt(u.searchParams.get("i"),10);if(!(i>=0&&i<FEEDS.length))return J({error:"bad feed"},0);return J(await feed(i),900)}
 if(path==="/api/brief")return J((await kget(env,"brief"))||{},300);
 if(path==="/api/trivia")return J((await kget(env,"trivia"))||{},300);
 return J({error:"not found"},0);
}
export default{
 async fetch(req,env){try{return await route(req,env)}catch(e){console.error(e);return J({error:"Something went wrong. Please try again shortly."},0)}},
 async scheduled(ev,env,ctx){ctx.waitUntil(daily(env,new Date(ev.scheduledTime).getUTCMinutes()).catch(function(e){console.error(e)}))}
};
