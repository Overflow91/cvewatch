// CVE record parsing shared by the app. Ported from the cve-watch-live Worker so titles,
// incident types, affected products and patch status read the same as on the website.
var SEV=["Critical","High","Medium","Low","Unknown"],PT=["Available","None yet","Unknown"];
var KW=[["Ransomware","ransomware"],["Remote code execution","remote code execution|execute arbitrary (code|commands)|arbitrary code execution|code execution"],["SQL injection","sql injection"],["Cross-site scripting","cross[- ]site scripting|\\bxss\\b"],["Command injection","command injection|os command"],["Path traversal","path traversal|directory traversal"],["Server-side request forgery","server[- ]side request forgery|\\bssrf\\b"],["Cross-site request forgery","cross[- ]site request forgery|\\bcsrf\\b"],["Privilege escalation","privilege escalation|escalate privileges|elevation of privilege|gain elevated privileges"],["Authentication bypass","authentication bypass|bypass authentication|missing authentication|improper authentication|authorization bypass|missing authorization"],["Denial of service","denial[- ]of[- ]service|\\bdos\\b|crash"],["Information disclosure","information disclosure|disclos\\w+ (of )?sensitive|exposure of sensitive|read arbitrary files|leak"],["Memory corruption","buffer overflow|out-of-bounds|use[- ]after[- ]free|heap overflow|stack overflow|memory corruption"],["File upload","unrestricted file upload|arbitrary file upload"],["Deserialization","deserializ"],["Hard-coded credentials","hard-?coded (credential|password|key)"]].map(function(x){return [x[0],new RegExp(x[1])]});
var CW={"79":"Cross-site scripting","89":"SQL injection","78":"Command injection","77":"Command injection","94":"Code injection","95":"Code injection","22":"Path traversal","23":"Path traversal","352":"Cross-site request forgery","918":"Server-side request forgery","502":"Deserialization","287":"Authentication bypass","306":"Authentication bypass","862":"Authentication bypass","863":"Authentication bypass","269":"Privilege escalation","119":"Memory corruption","120":"Memory corruption","122":"Memory corruption","787":"Memory corruption","125":"Memory corruption","416":"Memory corruption","476":"Denial of service","400":"Denial of service","770":"Denial of service","200":"Information disclosure","201":"Information disclosure","434":"File upload","798":"Hard-coded credentials","601":"Open redirect"};
export var NUM=/^(>=|<=|>|<)?\s*(\d+(?:\.\d+)?)(?:\s*-\s*(\d+(?:\.\d+)?))?$/,CVEID=/^CVE-\d{4}-\d{4,}$/;
var PREF=/\/commits?\/|\/pull\/\d|\/releases\/tag\/|\/security\/advisories\/GHSA|changeset|\/patches?\b|security-update|hotfix/i;
var NONE=/no (?:known )?(?:fix|patch)(?:es)? (?:is |are )?(?:currently )?available|(?:has|have) not (?:yet )?been (?:fixed|patched)|not yet (?:fixed|patched)|\bunpatched\b|(?:vendor|maintainer)s? (?:was|were) contacted[^.]{0,120}(?:did not|didn't) respond/i;
var FIXRE=[/\b(?:fixed|patched|addressed|resolved) in (?:version |release |build |v)?(\d[\w.\-]*\w)/i,/\b(?:before|prior to) (?:version |release |build |v)?(\d[\w.\-]*\w)/i,/\bupgrad\w* to (?:version |release |v)?(\d[\w.\-]*\w)/i];
var PRODRE=[[/^In the (Linux kernel)\b/,0],[/^([A-Z][\w.\-]+)'s [a-z]/,0],[/^(?:An? |The )?(?:\w+ ){0,3}?(?:vulnerability|issue|flaw|weakness) (?:was (?:discovered|found|identified) )?in (?:the )?([A-Z][\w.+\-]*(?: [A-Z0-9(][\w.+\-()]*){0,9})/,0],[/^(?:The )?(.{2,70}?) (plugin|theme) for WordPress/i,1],[/the following products? (?:is|are) affected: ([^;]{3,120}?)(?= before| prior to| through| up to| versions?\b|;|\.(?:\s|$))/i,0],[/^([A-Z][\w.+\-]*(?: [A-Z0-9][\w.+\-]*){0,4}) (?:is|are) (?:an?|the) /,0],[/\b(?:in|of|within) ([A-Za-z][\w.+\-]*(?: [A-Za-z0-9][\w.+\-]*){0,5}?) (?:before|prior to|through|up to|versions?|v?\d)/,0]];
var STOPW=/^(?:all|the|a|an|this|these|those|versions?|some|certain|multiple|its|their|default|affected|order|which|addition)\b/i;
function cap(s){return s?s.charAt(0).toUpperCase()+s.slice(1).toLowerCase():""}
function tc(s){return s.split(" ").map(function(w){return w?w.charAt(0).toUpperCase()+w.slice(1):w}).join(" ")}
function typeOf(d,cwe){var l=d.toLowerCase();for(var i=0;i<KW.length;i++){if(KW[i][1].test(l))return KW[i][0]}return CW[cwe]||"Other vulnerability"}
function short(d){var s=d.split(/\. |\n/)[0];return s.length>100?s.slice(0,97).replace(/\s+\S*$/,"")+"…":s}
function norm(d){return (d||"").replace(/^#{1,6}[^\n]*$/gm," ").replace(/[\x60*]{1,3}/g,"").replace(/\s+/g," ").trim()}
function derive(d){
 d=norm(d);var o={prod:"",fix:"",none:NONE.test(d)},m,i;
 for(i=0;i<PRODRE.length&&!o.prod;i++){m=d.match(PRODRE[i][0]);if(!m)continue;var p=m[1].trim(),k=p.lastIndexOf(" in ");if(k>=0)p=p.slice(k+4);if(STOPW.test(p))continue;o.prod=(p+(PRODRE[i][1]?" (WordPress "+m[2].toLowerCase()+")":"")).slice(0,80)}
 for(i=0;i<FIXRE.length&&!o.fix;i++){m=d.match(FIXRE[i]);if(m)o.fix=m[1]}
 return o;
}
function clip(s,n){return s.length>n?s.slice(0,n-1).replace(/\s+\S*$/,"")+"…":s}
function mkTitle(type,prod,d){return prod?(type==="Other vulnerability"?"Vulnerability":type)+" in "+prod:short(d)}
function mapCve(c){
 var d="";(c.descriptions||[]).forEach(function(x){if(!d&&x.lang==="en")d=x.value});
 d=norm(d);if(!d||/^\*\* ?REJECT/.test(d))return null;
 var best=null,m=c.metrics||{};
 ["cvssMetricV40","cvssMetricV31","cvssMetricV30"].forEach(function(k){(m[k]||[]).forEach(function(x){var v=x.cvssData;if(v&&v.baseScore!=null&&(!best||v.baseScore>best.s))best={s:v.baseScore,sev:v.baseSeverity,vec:v.vectorString||""}})});
 var sev=best?SEV.indexOf(cap(best.sev)):4;if(sev<0)sev=4;
 var cwe="";(c.weaknesses||[]).forEach(function(w){(w.description||[]).forEach(function(x){if(!cwe&&/^CWE-\d+$/.test(x.value))cwe=x.value.slice(4)})});
 var names=[],seen={},fixed="";
 (c.configurations||[]).forEach(function(cf){(cf.nodes||[]).forEach(function(n){(n.cpeMatch||[]).forEach(function(cm){
  if(!cm.vulnerable||names.length>=3)return;
  var p=(cm.criteria||"").split(":");if(p.length<6)return;
  var ven=p[3].replace(/_/g," "),pr=p[4].replace(/_/g," "),nm=tc(pr.indexOf(ven)===0?pr:ven+" "+pr);
  if(cm.versionEndExcluding){if(!fixed)fixed=cm.versionEndExcluding;nm+=" < "+cm.versionEndExcluding}
  else if(cm.versionEndIncluding)nm+=" <= "+cm.versionEndIncluding;
  if(!seen[nm]){seen[nm]=1;names.push(nm)}})})});
 var dv=derive(d);if(!names.length&&dv.prod)names.push(dv.prod);
 var pinfo="",patch=2,refs=(c.references||[]).filter(function(r){return /^https:/.test(r.url||"")}),i;
 for(i=0;i<refs.length&&!pinfo;i++){if((refs[i].tags||[]).indexOf("Patch")>=0)pinfo=refs[i].url}
 if(!pinfo&&fixed)pinfo="Fixed in "+fixed;
 if(!pinfo&&dv.fix)pinfo="Fixed in "+dv.fix;
 for(i=0;i<refs.length&&!pinfo;i++){if(PREF.test(refs[i].url))pinfo=refs[i].url}
 for(i=0;i<refs.length&&!pinfo;i++){if((refs[i].tags||[]).indexOf("Vendor Advisory")>=0)pinfo=refs[i].url}
 if(pinfo)patch=0;else if(dv.none)patch=1;
 var type=typeOf(d,cwe),prod=names.length?names[0].split(" <")[0]:"";
 var ts=Math.floor(Date.parse(c.published+"Z")/1000)||0;
 return {a:[c.id,clip(mkTitle(type,prod,d),110),type,sev,best?best.s:null,names.join("; ")||"Not specified",patch,pinfo.slice(0,160),ts,d.slice(0,4000),cwe,best?best.vec:""],sev:sev,patch:patch};
}
function obj(r){return {id:r.id,title:r.title,type:r.type,severity:SEV[r.sev],cvss:r.cvss==null?"":String(r.cvss),affected:r.affected,patch:PT[r.patch],patchInfo:r.patchinfo,published:r.pub?new Date(r.pub*1000).toISOString():"",description:r.descr,cwe:r.cwe?"CWE-"+r.cwe:"",vector:r.vec,kev:!!r.kev}}

// Map an NVD 2.0 "cve" object to the record shape the page uses (or null for rejected CVEs).
export function fromNvd(c,kevSet){
 var m=mapCve(c);if(!m)return null;var A=m.a;
 var o=obj({id:A[0],title:A[1],type:A[2],sev:A[3],cvss:A[4],affected:A[5],patch:A[6],patchinfo:A[7],pub:A[8],descr:A[9],cwe:A[10],vec:A[11],kev:kevSet&&kevSet.has(A[0])?1:0});
 o.sevIdx=A[3];
 return o;
}
// Same record built from a CVE.org (CVE JSON 5) record, used when NVD has not processed a CVE yet.
export function fromCveOrg(j){
 var cna=(j&&j.containers&&j.containers.cna)||{},meta=(j&&j.cveMetadata)||{};
 if(!meta.cveId||meta.state==="REJECTED")return null;
 var nvdLike={id:meta.cveId,published:(meta.datePublished||"").replace(/Z$/,"").slice(0,23),descriptions:cna.descriptions||[],metrics:{},weaknesses:[],configurations:[],references:(cna.references||[]).map(function(r){return {url:r.url,tags:r.tags||[]}})};
 (cna.metrics||[]).forEach(function(m){[["cvssV4_0","cvssMetricV40"],["cvssV3_1","cvssMetricV31"],["cvssV3_0","cvssMetricV30"]].forEach(function(k){if(m[k[0]]){(nvdLike.metrics[k[1]]=nvdLike.metrics[k[1]]||[]).push({cvssData:m[k[0]]})}})});
 (cna.problemTypes||[]).forEach(function(p){(p.descriptions||[]).forEach(function(d){if(d.cweId)nvdLike.weaknesses.push({description:[{value:d.cweId}]})})});
 var o=fromNvd(nvdLike);
 if(o&&cna.title&&o.title.indexOf(" in ")<0)o.title=clip(cna.title,110);
 if(o&&o.affected==="Not specified"){var a=(cna.affected||[]).filter(function(x){return x.product&&x.product!=="n/a"}).slice(0,3).map(function(x){return (x.vendor&&x.vendor!=="n/a"&&x.product.indexOf(x.vendor)!==0?x.vendor+" ":"")+x.product});if(a.length)o.affected=a.join("; ")}
 return o;
}
// A short title and product for a CVE from its description alone (OSV records, EPSS top list).
export function titleFrom(d){d=norm(d||"");var type=typeOf(d,""),p=derive(d).prod;return {title:clip(mkTitle(type,p,d),110),affected:p||"Not specified",type:type}}
export {SEV,PT,typeOf,derive,norm,clip};
