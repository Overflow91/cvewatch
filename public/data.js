// Live data layer. Answers the page's /api/... requests straight from public APIs
// (NVD, CISA KEV, FIRST EPSS, OSV, CVE.org, Have I Been Pwned). Nothing is stored on a
// server: results are kept in a short-lived cache on the device so tabs open quickly,
// work offline with the last data, and stay inside NVD's public rate limit.
// News, the daily brief and trivia come from this app's own relay Worker (/api/feed, /api/brief, /api/trivia).
import {fromNvd,fromCveOrg,titleFrom,SEV,CVEID,NUM,norm,clip} from "./cvemap.js";

var D=864e5,H=36e5,M=6e4;
var NVD="https://services.nvd.nist.gov/rest/json/cves/2.0?";
var KEV_URL="https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";
var EPSS="https://api.first.org/data/v1/epss";
var OSV="https://api.osv.dev/v1/";
var CVEORG="https://cveawg.mitre.org/api/cve/";
var HIBP="https://haveibeenpwned.com/api/v3/breaches";
var WINDOW_DAYS=183,NVD_MAX_DAYS=120,PAGE=25;
// Same names as the website; feeds 15-18 are the regional sources mixed into News unlabelled.
export var FEED_NAMES=["The Hacker News","Krebs on Security","SecurityWeek","CISA","The Record","Dark Reading","SANS ISC","Help Net Security","Security Affairs","Infosecurity Magazine","CyberScoop","The Register","NCSC UK","Schneier on Security","Graham Cluley"];
var REGIONAL=[15,16,17,18],RG_STRICT=[17,18];
var RGS=/cyber|hack|breach|ransom|malware|phish|scam|data leak|vulnerab|exploit|ddos|spyware|infosec/i;
var RGK=/cyber|hack|breach|ransom|malware|phish|scam|vulnerab|security|exploit|ddos|leak|attack/i;

// ---- settings that tests can change
export var cfg={nvdLimit:5,nvdWindow:31000,relay:"",now:function(){return Date.now()}};
function now(){return cfg.now()}

// ---- cache: memory first, then Cache Storage (survives reloads and works offline)
var MEM=new Map(),INFLIGHT=new Map(),CACHE_NAME="zerobrief-data-v1";
function ckey(k){return "https://zerobrief.cache/"+encodeURIComponent(k)}
async function store(){try{return typeof caches!=="undefined"?await caches.open(CACHE_NAME):null}catch(e){return null}}
// Callers asking for the same key at the same time share one load (no duplicate KEV or NVD downloads).
function cached(key,ttl,loader,opt){
 var m=MEM.get(key);if(m&&now()-m.t<ttl)return Promise.resolve(m.v);
 if(opt&&opt.cacheOnly)return load(key,ttl,loader,opt);
 var p=INFLIGHT.get(key);if(p)return p;
 p=load(key,ttl,loader,opt).finally(function(){INFLIGHT.delete(key)});
 INFLIGHT.set(key,p);return p;
}
async function load(key,ttl,loader,opt){
 opt=opt||{};var m=MEM.get(key),stale=m;
 if(m&&now()-m.t<ttl)return m.v;
 var st=await store();
 if(!m&&st){try{var r=await st.match(ckey(key));if(r){var t=+r.headers.get("x-t")||0,v=await r.json();stale={v:v,t:t};MEM.set(key,stale);if(now()-t<ttl)return v}}catch(e){}}
 if(opt.cacheOnly)return stale?stale.v:undefined;
 try{
  var val=await loader(),t2=now();
  if(MEM.size>400)MEM.delete(MEM.keys().next().value);
  MEM.set(key,{v:val,t:t2});
  if(st&&!opt.memOnly){try{await st.put(ckey(key),new Response(JSON.stringify(val),{headers:{"x-t":String(t2),"content-type":"application/json"}}))}catch(e){}}
  return val;
 }catch(e){if(stale){status.stale=true;return stale.v}throw e}
}
// Forget cached results (the Refresh button). Big daily lists (KEV, breaches) are kept.
export async function refresh(){
 var keep=/^(kev|hibp|osv:|cve:)/;
 Array.from(MEM.keys()).forEach(function(k){if(!keep.test(k))MEM.delete(k)});
 var st=await store();if(!st)return;
 try{(await st.keys()).forEach(function(r){var k=decodeURIComponent(r.url.split("/").pop());if(!keep.test(k))st.delete(r)})}catch(e){}
}

// ---- status shown in the header (NVD queue, offline data)
export var status={waiting:0,stale:false,listeners:[]};
function emit(){status.listeners.forEach(function(f){try{f(status)}catch(e){}})}
export function onStatus(f){status.listeners.push(f)}

// ---- NVD: one request at a time, at most 5 in any 30 seconds (NVD's limit without a key)
var hist=[],chain=Promise.resolve();
function sleep(ms){return new Promise(function(r){setTimeout(r,ms)})}
function nvd(params){
 status.waiting++;emit();
 var run=async function(){
  try{
   for(var tries=0;;tries++){
    for(;;){var n=Date.now();hist=hist.filter(function(t){return n-t<cfg.nvdWindow});if(hist.length<cfg.nvdLimit)break;await sleep(cfg.nvdWindow-(n-hist[0])+50)}
    hist.push(Date.now());
    var r=await fetch(NVD+params);
    if(r.ok)return await r.json();
    if(tries<2&&(r.status===403||r.status===429||r.status===503)){hist=hist.concat([Date.now(),Date.now(),Date.now(),Date.now(),Date.now()]);continue}
    throw new Error("NVD returned HTTP "+r.status);
   }
  }finally{status.waiting--;emit()}
 };
 var p=chain.then(run,run);chain=p.catch(function(){});return p;
}
function iso(ms){return new Date(ms).toISOString().slice(0,23)}
// Round "now" down so repeated requests share a cache key for a few minutes.
function endStamp(step){var n=now();return n-n%(step||10*M)+(step||10*M)}
// The 6-month window split into NVD's 120-day ranges, newest first.
function windows(){var e=endStamp(),s=e-WINDOW_DAYS*D,out=[];for(var b=e;b>s;b-=NVD_MAX_DAYS*D)out.push([Math.max(s,b-NVD_MAX_DAYS*D),b]);return out}
function range(w){return "pubStartDate="+iso(w[0])+"&pubEndDate="+iso(w[1])}
function q(o){return Object.keys(o).filter(function(k){return o[k]!==undefined&&o[k]!==""}).map(function(k){return o[k]===true?k:k+"="+encodeURIComponent(o[k])}).join("&")}

// ---- CISA KEV (GitHub mirror of the official feed; cisa.gov blocks browser requests)
async function kevAll(){
 return cached("kev",6*H,async function(){
  var r=await fetch(KEV_URL);if(!r.ok)throw new Error("CISA KEV returned HTTP "+r.status);
  var j=await r.json();
  var rows=(j.vulnerabilities||[]).map(function(v){return {id:v.cveID,added:v.dateAdded,vendor:v.vendorProject||"",product:v.product||"",name:v.vulnerabilityName||"",descr:(v.shortDescription||"").slice(0,2000),action:(v.requiredAction||"").slice(0,1000),due:v.dueDate||"",ransom:v.knownRansomwareCampaignUse==="Known"?1:0}});
  rows.sort(function(a,b){return a.added<b.added?1:a.added>b.added?-1:a.id<b.id?1:-1});
  return {rows:rows,meta:{count:j.count||rows.length,released:j.dateReleased||"",version:j.catalogVersion||""}};
 });
}
var kevIdx=null,kevIdxSrc=null;
async function kevMap(){try{var k=await kevAll();if(kevIdxSrc!==k){kevIdxSrc=k;kevIdx=new Map(k.rows.map(function(r){return [r.id,r]}))}return kevIdx}catch(e){return kevIdx||new Map()}}
function markKev(rows,km){rows.forEach(function(c){c.kev=km.has(c.id)});return rows}

// ---- NVD lists
function mapList(j){return (j.vulnerabilities||[]).map(function(v){return fromNvd(v.cve)}).filter(Boolean)}
// Every CVE published in the last 48 hours (one or two requests). Feeds Overview, New and Trends.
async function recent48(){
 var rows=await cached("h48",15*M,async function(){
  var e=endStamp(5*M),base=range([e-2*D,e])+"&noRejected&resultsPerPage=2000",out=[],idx=0,total=1;
  while(idx<total&&idx<6000){var j=await nvd(base+"&startIndex="+idx);total=j.totalResults||0;var vs=j.vulnerabilities||[];out=out.concat(mapList(j));idx+=vs.length;if(!vs.length)break}
  return out;
 });
 return markKev(rows.map(function(c){return Object.assign({},c)}),await kevMap());
}
// Count of matching CVEs in one window (1-row request, cached).
function nvdCount(p,ttl){return cached("cnt:"+p,ttl||10*M,async function(){return (await nvd(p+"&resultsPerPage=1")).totalResults||0})}
// Newest-first slice [off, off+n) of one window. NVD returns oldest first, so read from the end.
async function nvdSlice(p,total,off,n){
 if(off>=total||n<=0)return [];
 var start=Math.max(0,total-off-n),cnt=total-off-start;
 var rows=await cached("pg:"+p+"|"+start+"|"+cnt,10*M,async function(){return mapList(await nvd(p+"&startIndex="+start+"&resultsPerPage="+cnt))});
 return rows.slice().sort(function(a,b){return a.published<b.published?1:a.published>b.published?-1:0});
}
// Newest-first paging across the 6-month window (two NVD date ranges).
async function pagedWindow(filters,page){
 var ws=windows(),off=(page-1)*PAGE,need=PAGE,rows=[],total=0,counts=[];
 for(var i=0;i<ws.length;i++){counts.push(await nvdCount(range(ws[i])+"&noRejected"+(filters?"&"+filters:"")));total+=counts[i]}
 var skip=off;
 for(i=0;i<ws.length&&need>0;i++){
  var c=counts[i];if(skip>=c){skip-=c;continue}
  var part=await nvdSlice(range(ws[i])+"&noRejected"+(filters?"&"+filters:""),c,skip,need);
  rows=rows.concat(part);need-=part.length;skip=0;
 }
 return {rows:rows,total:total};
}
function sevParam(s){return s?"cvssV3Severity="+s.toUpperCase():""}
function scoreToSev(qs){var m=qs.match(NUM);if(!m)return null;var x=parseFloat(m[2]);if(x>10)return null;if(m[1]==="<"||m[1]==="<=")x=Math.max(0,x-0.1);return x>=9?"Critical":x>=7?"High":x>=4?"Medium":"Low"}

async function cves(p){
 var sev=SEV.indexOf(p.get("sev")||"")>=0&&p.get("sev")!=="Unknown"?p.get("sev"):"",kev=p.get("kev")==="1",qs=(p.get("q")||"").trim().slice(0,80),page=Math.max(1,Math.min(4000,parseInt(p.get("page"))||1)),note="";
 var km=await kevMap();
 if(CVEID.test(qs.toUpperCase())){var one=await cve(qs.toUpperCase());return {rows:one&&!one.error?[one]:[],total:one&&!one.error?1:0,more:false}}
 var bucket=qs?scoreToSev(qs):null;
 if(bucket){note="Live data can’t filter by exact score, so this shows "+bucket+" CVEs (the band that "+qs+" falls in).";sev=bucket;qs=""}
 var f=[sevParam(sev),kev?"hasKev":"",qs?"keywordSearch="+encodeURIComponent(qs):""].filter(Boolean).join("&");
 var r=await pagedWindow(f,page);markKev(r.rows,km);
 if(p.get("sort")==="sev")r.rows.sort(function(a,b){return a.sevIdx-b.sevIdx||(+b.cvss||0)-(+a.cvss||0)||(a.published<b.published?1:-1)});
 return {rows:r.rows,total:r.total,more:page*PAGE<r.total,note:note};
}
async function newest(){
 var rows=(await recent48()).filter(function(c){return now()-Date.parse(c.published)<=2*D+H});
 var sorted=rows.slice().sort(function(a,b){return a.sevIdx-b.sevIdx||(+b.cvss||0)-(+a.cvss||0)});
 return {rows:sorted.slice(0,150),total:rows.length};
}

// ---- watchlist: one NVD keyword search per term and window, merged newest first
function wterms(s){return (s||"").split("|").map(function(t){return t.toLowerCase().replace(/[^a-z0-9 ._\-]/g," ").replace(/\s+/g," ").trim()}).filter(function(t){return t.length>=2}).slice(0,15)}
async function watchTerm(t,opt){
 return cached("w:"+t,30*M,async function(){
  var out=[],ws=windows();
  for(var i=0;i<ws.length;i++){
   var p=range(ws[i])+"&noRejected&keywordSearch="+encodeURIComponent(t),j=await nvd(p+"&resultsPerPage=2000"),tot=j.totalResults||0;
   if(tot>2000)j=await nvd(p+"&resultsPerPage=2000&startIndex="+(tot-2000));
   out=out.concat(mapList(j));
  }
  return out;
 },opt);
}
async function watch(p){
 var ts=wterms(p.get("t")),days=Math.min(30,parseInt(p.get("days"))||0),page=Math.max(1,parseInt(p.get("page"))||1);
 if(!ts.length)return {rows:[],total:0,more:false};
 var lists=[],missing=0;
 for(var i=0;i<ts.length;i++){var l=await watchTerm(ts[i],days?{cacheOnly:true}:null);if(l===undefined)missing++;else lists.push(l)}
 if(days&&missing)return {rows:[],total:null,more:false};
 var seen=new Set(),all=[],since=days?now()-days*D:0;
 lists.forEach(function(l){l.forEach(function(c){if(!seen.has(c.id)&&(!since||Date.parse(c.published)>=since)){seen.add(c.id);all.push(c)}})});
 all.sort(function(a,b){return a.published<b.published?1:a.published>b.published?-1:0});
 var rows=markKev(all.slice((page-1)*PAGE,page*PAGE).map(function(c){return Object.assign({},c)}),await kevMap());
 return {rows:rows,total:all.length,more:page*PAGE<all.length};
}

// ---- EPSS
var EPS=new Map();
async function epss(ids){
 var out={},miss=[];
 ids.forEach(function(id){var m=EPS.get(id);if(m&&now()-m.t<6*H){if(m.v)out[id]=m.v}else miss.push(id)});
 for(var i=0;i<miss.length;i+=100){
  var ch=miss.slice(i,i+100),r=await fetch(EPSS+"?cve="+ch.join(","));if(!r.ok)continue;
  var j=await r.json(),t=now();(j.data||[]).forEach(function(x){out[x.cve]={e:+x.epss,p:+x.percentile};EPS.set(x.cve,{v:out[x.cve],t:t})});
  ch.forEach(function(id){if(!out[id])EPS.set(id,{v:null,t:t})});
 }
 return out;
}
// Short title for a CVE without spending NVD requests: KEV name, recent list, else OSV.
async function osvRec(id){return cached("osv:"+id,D,async function(){var r=await fetch(OSV+"vulns/"+encodeURIComponent(id));if(r.status===404)return null;if(!r.ok)throw new Error("OSV returned HTTP "+r.status);return r.json()})}
async function brief48(){try{var h=await cached("h48",15*M,null,{cacheOnly:true});return new Map((h||[]).map(function(c){return [c.id,c]}))}catch(e){return new Map()}}
async function epssTop(){
 return cached("epsstop",6*H,async function(){
  var y=new Date(now()).getUTCFullYear(),data=[];
  for(var k=0;k<2&&data.length<40;k++){var r=await fetch(EPSS+"?q=CVE-"+(y-k)+"&epss-gt=0.1&order=!epss&limit=100");if(!r.ok)throw new Error("EPSS returned HTTP "+r.status);data=data.concat(((await r.json()).data||[]).filter(function(x){return CVEID.test(x.cve)}))}
  data.sort(function(a,b){return b.epss-a.epss});data=data.slice(0,40);
  var km=await kevMap(),recent=await brief48();
  var items=await Promise.all(data.map(async function(x){
   var c=recent.get(x.cve)||null,kv=km.get(x.cve)||null;
   if(!c){try{var o=await osvRec(x.cve);if(o){var tf=titleFrom(o.details||o.summary);c={id:x.cve,title:tf.title,affected:tf.affected}}}catch(e){}}
   return {id:x.cve,epss:+x.epss,pct:+x.percentile,cve:c?{id:c.id,title:c.title,affected:c.affected}:null,kev:kv?{id:kv.id,name:kv.name,added:kv.added,ransom:kv.ransom}:null};
  }));
  return {at:now(),year:y,items:items};
 });
}

// ---- single CVE (detail drawer and Lookup): NVD, falling back to CVE.org, plus OSV packages
async function cve(id){
 var o=await cached("cve:"+id,D,async function(){
  var rec=null,refs=[];
  try{var j=await nvd("cveId="+encodeURIComponent(id)),v=(j.vulnerabilities||[])[0];if(v){rec=fromNvd(v.cve);refs=(v.cve.references||[]).map(function(r){return r.url})}}catch(e){rec=null}
  if(!rec){var r=await fetch(CVEORG+encodeURIComponent(id));if(r.ok){var cj=await r.json();rec=fromCveOrg(cj);refs=(((cj.containers||{}).cna||{}).references||[]).map(function(x){return x.url});if(rec)rec.source="CVE.org"}}
  if(!rec)return {error:"not found"};
  rec.refs=refs.filter(function(u){return /^https:\/\//.test(u||"")}).slice(0,8);
  return rec;
 });
 if(o.error)return o;
 o=Object.assign({},o);var km=await kevMap(),k=km.get(id)||null;o.kev=!!k;o.kevInfo=k;
 try{var os=await osvRec(id);o.packages=osvPackages(os)}catch(e){o.packages=[]}
 return o;
}
function osvPackages(rec){
 if(!rec)return [];var out=[];
 (rec.affected||[]).forEach(function(a){var pk=a.package;if(!pk||!pk.name||!pk.ecosystem)return;var fixed=[];(a.ranges||[]).forEach(function(r){if(r.type==="GIT")return;(r.events||[]).forEach(function(e){if(e.fixed)fixed.push(e.fixed)})});out.push({ecosystem:pk.ecosystem,name:pk.name,fixed:fixed.slice(0,4)})});
 var seen={};return out.filter(function(x){var k=x.ecosystem+"|"+x.name;if(seen[k])return false;seen[k]=1;return true}).slice(0,12);
}

// ---- OSV package search (Packages tab)
export var ECOSYSTEMS=["npm","PyPI","Maven","Go","NuGet","RubyGems","crates.io","Packagist","Pub","Hex","Debian","Ubuntu","Alpine"];
async function packages(p){
 var name=(p.get("name")||"").trim().slice(0,120),eco=p.get("eco")||"",ver=(p.get("version")||"").trim().slice(0,60);
 if(!name||ECOSYSTEMS.indexOf(eco)<0)return {rows:[],total:0};
 return cached("pkg:"+eco+"|"+name+"|"+ver,6*H,async function(){
  var body={package:{name:name,ecosystem:eco}};if(ver)body.version=ver;
  var all=[],tok="";
  for(var i=0;i<5;i++){var b=Object.assign({},body);if(tok)b.page_token=tok;var r=await fetch(OSV+"query",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(b)});if(!r.ok)throw new Error("OSV returned HTTP "+r.status);var j=await r.json();all=all.concat(j.vulns||[]);tok=j.next_page_token;if(!tok)break}
  var rows=all.map(function(v){
   var cveId=(v.aliases||[]).concat([v.id]).filter(function(a){return CVEID.test(a)})[0]||"",fixed=[],sev="";
   (v.affected||[]).forEach(function(a){if(a.package&&a.package.name!==name)return;(a.ranges||[]).forEach(function(r){(r.events||[]).forEach(function(e){if(e.fixed&&fixed.indexOf(e.fixed)<0)fixed.push(e.fixed)})});var ds=a.database_specific||{};if(!sev&&ds.severity)sev=String(ds.severity)});
   var ds2=v.database_specific||{};if(!sev&&ds2.severity)sev=String(ds2.severity);
   sev=sev?sev.charAt(0).toUpperCase()+sev.slice(1).toLowerCase():"";if(sev==="Moderate")sev="Medium";if(SEV.indexOf(sev)<0)sev="Unknown";
   return {id:v.id,cve:cveId,summary:clip(norm(v.summary||v.details||""),160),details:clip(norm(v.details||""),600),published:v.published||"",modified:v.modified||"",fixed:fixed.slice(0,4),severity:sev,url:"https://osv.dev/vulnerability/"+encodeURIComponent(v.id)};
  }).sort(function(a,b){return a.published<b.published?1:-1});
  return {rows:rows,total:rows.length};
 });
}

// ---- Have I Been Pwned breaches (the public breach list, no key)
function strip(s){return String(s||"").replace(/<[^>]+>/g," ").replace(/&quot;/g,'"').replace(/&#39;|&apos;/g,"'").replace(/&lt;/g,"<").replace(/&gt;/g,">").replace(/&amp;/g,"&").replace(/\s+/g," ").trim()}
async function breaches(p){
 var all=await cached("hibp",D,async function(){
  var r=await fetch(HIBP);if(!r.ok)throw new Error("Have I Been Pwned returned HTTP "+r.status);
  var cut=new Date(now()-365*D).toISOString().slice(0,10);
  return ((await r.json())||[]).filter(function(b){return b&&b.Name&&String(b.AddedDate||"").slice(0,10)>=cut}).map(function(b){return {name:String(b.Name).slice(0,80),title:strip(b.Title||b.Name).slice(0,120),domain:String(b.Domain||"").slice(0,120),bdate:String(b.BreachDate||"").slice(0,10),adate:String(b.AddedDate||"").slice(0,19),cnt:+b.PwnCount||0,descr:strip(b.Description).slice(0,1500),classes:(b.DataClasses||[]).slice(0,25).join("|"),verified:b.IsVerified?1:0,spam:b.IsSpamList?1:0,fab:b.IsFabricated?1:0}}).sort(function(a,b){return a.adate<b.adate?1:-1});
 });
 var qs=(p.get("q")||"").trim().toLowerCase().slice(0,60),page=Math.max(1,parseInt(p.get("page"))||1);
 var rows=qs?all.filter(function(b){return (b.title+" "+b.domain+" "+b.classes).toLowerCase().indexOf(qs)>=0}):all;
 var c30=new Date(now()-30*D).toISOString().slice(0,10),l=all.filter(function(b){return b.adate.slice(0,10)>=c30});
 return {rows:rows.slice((page-1)*PAGE,page*PAGE),total:rows.length,last30:{n:l.length,a:l.reduce(function(s,b){return s+b.cnt},0),m:l.reduce(function(s,b){return Math.max(s,b.cnt)},0)}};
}

// ---- KEV tab
async function kev(p){
 var k=await kevAll(),qs=(p.get("q")||"").trim().toLowerCase().slice(0,60),page=Math.max(1,parseInt(p.get("page"))||1),rans=p.get("ransom")==="1";
 var rows=k.rows.filter(function(r){return (!rans||r.ransom)&&(!qs||(r.id+" "+r.vendor+" "+r.product+" "+r.name).toLowerCase().indexOf(qs)>=0)});
 return {rows:rows.slice((page-1)*PAGE,page*PAGE),total:rows.length,meta:k.meta};
}

// ---- news, brief and trivia through the relay Worker
async function relay(path,ttl){return cached("r:"+path,ttl,async function(){var r=await fetch(cfg.relay+path);if(!r.ok)throw new Error("HTTP "+r.status);return r.json()})}
async function feeds(){
 var ids=[];for(var i=0;i<19;i++)ids.push(i);
 return Promise.all(ids.map(function(i){return relay("/api/feed?i="+i,15*M).catch(function(e){return {name:FEED_NAMES[i]||"",items:[],err:e.message}})}));
}
async function newsAll(){
 var fs=await feeds(),items=[],seen=new Set(),cut=Math.floor(now()/1000)-7*86400,pool=[],keys=new Set();
 fs.forEach(function(f,i){if(REGIONAL.indexOf(i)>=0)return;(f.items||[]).forEach(function(n){if(n.pub<cut||seen.has(n.url))return;seen.add(n.url);items.push({url:n.url,title:n.title,source:f.name,pub:n.pub,summary:n.summary})})});
 // Up to 5 regional articles, chosen as the website does, shown like any other source.
 REGIONAL.forEach(function(i){var f=fs[i]||{};(f.items||[]).forEach(function(n){
  var src=n.src||f.name;if(!src||n.pub<Math.floor(now()/1000)-3*86400||seen.has(n.url))return;
  var t=n.title;if(n.src&&t.slice(-(n.src.length+3))===" - "+n.src)t=t.slice(0,-(n.src.length+3));
  var sm=n.summary||"";if(sm.indexOf(t.slice(0,40))===0)sm="";
  if(!RGK.test(t+" "+sm)||(RG_STRICT.indexOf(i)>=0&&!RGS.test(t)))return;
  var key=t.toLowerCase().replace(/[^a-z0-9]/g,"").slice(0,60);if(keys.has(key))return;keys.add(key);
  pool.push({url:n.url,title:t,source:src,pub:n.pub,summary:sm});
 })});
 pool.sort(function(a,b){return b.pub-a.pub}).slice(0,5).forEach(function(n){seen.add(n.url);items.push(n)});
 items.sort(function(a,b){return b.pub-a.pub});
 return {items:items,feeds:fs};
}
async function news(p){
 var a=await newsAll(),nq=(p.get("q")||"").trim().toLowerCase().slice(0,60),src=(p.get("src")||"").slice(0,60),anc=Math.floor(now()/1000)-86400;
 return a.items.filter(function(n){return (!src||n.source===src)&&(!nq||(n.title+" "+n.summary+" "+n.source).toLowerCase().indexOf(nq)>=0)}).filter(function(n,i){return n.pub>=anc||i<25}).slice(0,100).map(function(n){return {url:n.url,title:n.title,source:n.source,summary:n.summary,published:new Date(n.pub*1000).toISOString()}});
}
async function sources(){
 var a=await newsAll(),st={},all=FEED_NAMES.slice();
 a.feeds.forEach(function(f,i){if(i<15)st[FEED_NAMES[i]]=f.err?{err:f.err}:{ok:1,n:(f.items||[]).length}});
 a.items.forEach(function(n){if(all.indexOf(n.source)<0)all.push(n.source)});all.sort();
 return {feeds:FEED_NAMES,all:all,status:st};
}

// ---- Overview and Trends
async function overview(){
 // News, the brief and KEV don't use the NVD queue, so they load while NVD answers.
 // The EPSS list waits for the 48-hour list so it can take CVE titles from it instead of asking OSV.
 var nwP=news(new URLSearchParams()).then(function(n){return n.slice(0,6)},function(){return []});
 var brP=relay("/api/brief",30*M).then(function(b){return b&&b.events?{title:b.title,overview:b.overview,generated:b.generated}:null},function(){return null});
 var kP=kevAll();kP.catch(function(){});
 var h=await recent48(),cut=now()-D,by={};
 h.forEach(function(c){if(Date.parse(c.published)>=cut)by[c.sevIdx]=(by[c.sevIdx]||0)+1});
 var et=await epssTop().catch(function(){return {items:[]}});
 var k=await kP,since=new Date(now()-7*D).toISOString().slice(0,10),nw=await nwP,br=await brP;
 return {last24:Object.keys(by).map(function(s){return {sev:+s,c:by[s]}}),kevNew7:k.rows.filter(function(r){return r.added>=since}).length,kevLatest:k.rows.slice(0,6),epssTop:et.items.slice(0,6),news:nw,brief:br};
}
// Weekly CVE counts by severity (CVSS v3) for the last 4 weeks, one small NVD request per number.
// Each finished week is kept for a week, so after the first visit only the current week is re-counted.
var SEVQ=["CRITICAL","HIGH","MEDIUM","LOW"];
function weekStart(ms){var d=new Date(ms),day=(d.getUTCDay()+6)%7;return Date.UTC(d.getUTCFullYear(),d.getUTCMonth(),d.getUTCDate())-day*D}
var trendJob=null;
function weekKeys(){var w0=weekStart(now()),out=[];for(var i=3;i>=0;i--)out.push(w0-i*7*D);return out}
async function weekCounts(ws,cur,opt){
 var e=cur?endStamp(30*M):ws+7*D,p=range([ws,e])+"&noRejected";
 return cached("wk:"+ws+(cur?":"+e:""),cur?6*H:7*D,async function(){
  var tot=await nvdCount(p,cur?6*H:7*D),c=[0,0,0,0,0],s=0;
  for(var i=0;i<4;i++){c[i]=await nvdCount(p+"&"+sevParam(SEVQ[i]),cur?6*H:7*D);s+=c[i]}
  c[4]=Math.max(0,tot-s);return {w:ws/1000,c:c};
 },opt);
}
async function trends(){
 var keys=weekKeys(),weeks=[],pending=0;
 for(var i=0;i<keys.length;i++){var w=await weekCounts(keys[i],i===keys.length-1,{cacheOnly:true});if(w)weeks.push(w);else pending++}
 if(pending&&!trendJob){trendJob=(async function(){for(var i=0;i<keys.length;i++){try{await weekCounts(keys[i],i===keys.length-1)}catch(e){}}})().finally(function(){trendJob=null})}
 var kP=kevAll();kP.catch(function(){});
 var h=await recent48(),ty={},ve={},patch={};
 h.forEach(function(c){ty[c.type]=(ty[c.type]||0)+1;
  if(c.affected&&c.affected!=="Not specified"){var n=/\(WordPress /.test(c.affected)?"WordPress plugins and themes":c.affected.split(" ")[0].toLowerCase();n=n.indexOf(" ")<0?(n.length<=3?n.toUpperCase():n.charAt(0).toUpperCase()+n.slice(1)):n;ve[n]=(ve[n]||0)+1}
  var pk=c.sevIdx+"|"+["Available","None yet","Unknown"].indexOf(c.patch);patch[pk]=(patch[pk]||0)+1});
 function top(o,n){return Object.keys(o).map(function(k){return {n:k,c:o[k]}}).sort(function(a,b){return b.c-a.c}).slice(0,n)}
 var k=await kP,from=new Date(now()-365*D).toISOString().slice(0,7),km={};
 k.rows.forEach(function(r){var m=r.added.slice(0,7);if(m<from)return;var o=km[m]||(km[m]={m:m,c:0,r:0});o.c++;o.r+=r.ransom});
 return {at:now(),weeks:weeks,pending:pending,types:top(ty,10),vendors:top(ve,12),kev:Object.keys(km).sort().map(function(m){return km[m]}),patch:patch,recent:h.length};
}

// ---- router: the page calls api("/api/...") exactly as it did on the website
export async function api(path){
 var u=new URL(path,"https://app.local"),p=u.searchParams,r=u.pathname;
 if(r==="/api/overview")return overview();
 if(r==="/api/cves")return cves(p);
 if(r==="/api/new")return newest();
 if(r==="/api/kev")return kev(p);
 if(r==="/api/epss")return epss((p.get("ids")||"").toUpperCase().split(",").filter(function(x){return CVEID.test(x)}).slice(0,100));
 if(r==="/api/epsstop")return epssTop();
 if(r==="/api/watch")return watch(p);
 if(r==="/api/news")return news(p);
 if(r==="/api/sources")return sources();
 if(r==="/api/breaches")return breaches(p);
 if(r==="/api/trends")return trends();
 if(r==="/api/packages")return packages(p);
 if(r==="/api/brief")return relay("/api/brief",30*M);
 if(r==="/api/trivia")return relay("/api/trivia",30*M);
 if(r.indexOf("/api/cve/")===0){var id=decodeURIComponent(r.slice(9)).toUpperCase();if(!CVEID.test(id))return {error:"bad id"};return cve(id)}
 throw new Error("unknown request");
}
