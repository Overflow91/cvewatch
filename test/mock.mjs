// Fake versions of every outside service the app uses, so tests run offline and repeatably.
export var NOW=Date.UTC(2026,11,21,12,0,0);
var H=36e5,D=864e5;
var PRODS=["Fortinet FortiOS","Microsoft Windows","Apache HTTP Server","Ivanti Connect Secure"];
var TYPES=["SQL injection","remote code execution","cross-site scripting","path traversal","privilege escalation"];
var SEVS=[[9.8,"CRITICAL"],[7.5,"HIGH"],[5.3,"MEDIUM"],[3.1,"LOW"],null];
export var CVES=[];
for(var i=0;i<1000;i++){
 var pub=NOW-i*4.4*H-60000,s=SEVS[i%5],prod=PRODS[i%4];
 CVES.push({id:"CVE-2026-"+(10000+i),published:new Date(pub).toISOString().slice(0,23),pubMs:pub,sev:s?s[1]:"",kev:i%50===0,
  cve:{id:"CVE-2026-"+(10000+i),published:new Date(pub).toISOString().slice(0,23),descriptions:[{lang:"en",value:"A "+TYPES[i%5]+" vulnerability in "+prod+" before 7."+i+".1 allows remote attackers to do things."}],
   metrics:s?{cvssMetricV31:[{cvssData:{baseScore:s[0],baseSeverity:s[1],vectorString:"CVSS:3.1/AV:N"}}]}:{},weaknesses:[],configurations:[],references:[{url:"https://example.com/advisory/"+i,tags:i%3===0?["Patch"]:[]}]}});
}
export var KEV=CVES.filter(function(c){return c.kev}).map(function(c,n){return {cveID:c.id,vendorProject:"Vendor"+n,product:"Product"+n,vulnerabilityName:"Bug "+n,dateAdded:new Date(c.pubMs+D).toISOString().slice(0,10),shortDescription:"desc",requiredAction:"Patch it.",dueDate:"2027-01-10",knownRansomwareCampaignUse:n%2?"Known":"Unknown"}});
export var calls=[];
export var fail={};
function json(o,status){return new Response(JSON.stringify(o),{status:status||200,headers:{"content-type":"application/json"}})}
function nvd(u){
 var p=u.searchParams,list=CVES.slice();
 if(p.get("cveId")){var one=list.filter(function(c){return c.id===p.get("cveId")});return json({totalResults:one.length,vulnerabilities:one.map(function(c){return {cve:c.cve}})})}
 var s=p.get("pubStartDate"),e=p.get("pubEndDate");
 if(s){var sm=Date.parse(s+"Z"),em=Date.parse(e+"Z");if(em-sm>120*D+1)return json({},404);list=list.filter(function(c){return c.pubMs>=sm&&c.pubMs<=em})}
 if(p.get("cvssV3Severity"))list=list.filter(function(c){return c.sev===p.get("cvssV3Severity")});
 if(p.has("hasKev"))list=list.filter(function(c){return c.kev});
 if(p.get("keywordSearch")){var w=p.get("keywordSearch").toLowerCase().split(/\s+/);list=list.filter(function(c){var d=c.cve.descriptions[0].value.toLowerCase();return w.every(function(x){return d.indexOf(x)>=0})})}
 list.sort(function(a,b){return a.pubMs-b.pubMs});
 var st=+p.get("startIndex")||0,n=Math.min(2000,+p.get("resultsPerPage")||2000);
 return json({totalResults:list.length,startIndex:st,vulnerabilities:list.slice(st,st+n).map(function(c){return {cve:c.cve}})});
}
function feedXml(name,n,regional){
 var items="";for(var i=0;i<n;i++){var t=regional?(i%2?"Cyber attack hits council "+i:"Election poll "+i):name+" story "+i;items+="<item><title>"+t+"</title><link>https://news.test/"+encodeURIComponent(name)+"/"+i+"</link><pubDate>"+new Date(NOW-i*3*H).toUTCString()+"</pubDate><description>Summary "+i+"</description></item>"}
 return "<rss><channel>"+items+"</channel></rss>";
}
export async function fetchMock(input,init){
 var url=typeof input==="string"?input:input.url,u=new URL(url);calls.push({url:url,t:Date.now()});
 if(fail[u.host])return new Response("down",{status:503});
 if(u.host==="services.nvd.nist.gov")return nvd(u);
 if(u.host==="raw.githubusercontent.com")return json({count:KEV.length,dateReleased:"2026-12-20T10:00:00Z",catalogVersion:"x",vulnerabilities:KEV});
 if(u.host==="api.first.org"){
  if(u.searchParams.get("cve"))return json({data:u.searchParams.get("cve").split(",").map(function(id,i){return {cve:id,epss:String(0.01*(i+1)),percentile:"0.5"}})});
  var y=u.searchParams.get("q");return json({data:y==="CVE-2026"?[{cve:"CVE-2026-10000",epss:"0.9",percentile:"0.99"},{cve:"CVE-2026-99999",epss:"0.5",percentile:"0.98"}]:[]});
 }
 if(u.host==="api.osv.dev"){
  if(u.pathname==="/v1/query"){var b=JSON.parse(init.body);if(b.package.name!=="lodash")return json({});return json({vulns:[{id:"GHSA-aaaa",summary:"Prototype pollution in lodash",details:"Long details",aliases:["CVE-2020-8203"],published:"2020-07-01T00:00:00Z",affected:[{package:{name:"lodash",ecosystem:"npm"},ranges:[{type:"SEMVER",events:[{introduced:"0"},{fixed:"4.17.19"}]}],database_specific:{severity:"HIGH"}}]}]})}
  var id=decodeURIComponent(u.pathname.split("/").pop());
  if(id==="CVE-2026-99999")return json({id:id,details:"A remote code execution vulnerability in Acme Widget Server allows attackers to run code.",affected:[{package:{name:"acme-widget",ecosystem:"npm"},ranges:[{type:"SEMVER",events:[{introduced:"0"},{fixed:"2.0.1"}]}]}]});
  return json({code:5,message:"Bug not found."},404);
 }
 if(u.host==="cveawg.mitre.org"){var cid=u.pathname.split("/").pop();if(cid==="CVE-2026-55555")return json({cveMetadata:{cveId:cid,state:"PUBLISHED",datePublished:"2026-12-21T08:00:00.000Z"},containers:{cna:{title:"Overflow in Gizmo",descriptions:[{lang:"en",value:"Gizmo 1.0 has a buffer overflow."}],affected:[{vendor:"Acme",product:"Gizmo"}],metrics:[{cvssV3_1:{baseScore:8.1,baseSeverity:"HIGH",vectorString:"CVSS:3.1/X"}}],references:[{url:"https://acme.test/adv"}]}}});return json({},404)}
 if(u.host==="haveibeenpwned.com")return json([{Name:"Acme",Title:"Acme Corp",Domain:"acme.test",BreachDate:"2026-11-01",AddedDate:new Date(NOW-5*D).toISOString(),PwnCount:2000000,Description:"<p>Acme &amp; friends</p>",DataClasses:["Email addresses","Passwords"],IsVerified:true},{Name:"Old",Title:"Old",AddedDate:"2020-01-01T00:00:00Z",PwnCount:5}]);
 if(u.host==="relay.test"){
  if(u.pathname==="/api/feed"){var i=+u.searchParams.get("i"),names=["The Hacker News","Krebs on Security"];var nm=i<15?(names[i]||"Feed "+i):["SecurityBrief Australia","Australian Cyber Security Magazine","iTnews","The Guardian"][i-15];
   var {parseFeed}=await import("../worker/relay.js");return json(i===3?{name:"CISA",items:[],err:"HTTP 520"}:{name:nm,items:parseFeed(feedXml(nm,i<15?3:8,i>=15))})}
  if(u.pathname==="/api/brief")return json({title:"Brief",overview:"Things happened.",events:[{heading:"A",paragraphs:["p"]}],links:[],generated:NOW});
  if(u.pathname==="/api/trivia")return json({qs:[{question:"Q?",options:["a","b"],answer:0,explanation:"e"}],at:NOW});
 }
 return new Response("not mocked: "+url,{status:599});
}
