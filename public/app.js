// ZeroBrief app: the website's views, reading live data through data.js.
import {api as dataApi,refresh,status as DS,onStatus,ECOSYSTEMS} from "./data.js";
import {PROVIDERS,loadCfg,saveCfg,forget,models,ownBrief} from "./ai.js";

var ICO={overview:"M3 3h7v9H3zM14 3h7v5h-7zM14 12h7v9h-7zM3 16h7v5H3z",cves:"M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01",new:"M12 2v4M12 18v4M4.9 4.9l2.8 2.8M16.3 16.3l2.8 2.8M2 12h4M18 12h4M4.9 19.1l2.8-2.8M16.3 7.7l2.8-2.8",exploited:"M12 2c1 4 5 5.5 5 10a5 5 0 0 1-10 0c0-2 1-3.5 2-4.5 0 2 1 3 2 3 0-3-1-5 1-8.5z",watch:"M1 12s4-8 11-8 11 8 11 8-4 8-11 8S1 12 1 12zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",news:"M4 4h13v16H6a2 2 0 0 1-2-2zM17 8h3v10a2 2 0 0 1-2 2M8 8h5M8 12h5M8 16h3",brief:"M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M8 13h8M8 17h8",trivia:"M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3M12 17h.01M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z",flag:"M4 22V4s1.5-1 5-1 5 2 8 2 3-1 3-1v11s-1 1-3 1-5-2-8-2-5 1-5 1",lookup:"M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3",trends:"M3 3v18h18M7 15l4-4 3 3 6-7",breaches:"M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4M12 15v2",packages:"M21 8l-9-5-9 5 9 5 9-5zM3 8v8l9 5 9-5V8M12 13v8"};
var TABS=[["overview","Overview"],["cves","All CVEs"],["new","New (48h)"],["exploited","Exploited"],["trends","Trends"],["breaches","Breaches"],["watch","Watchlist"],["news","News"],["brief","Daily brief"],["trivia","Trivia"],["flag","Flagged"],["lookup","Lookup"],["packages","Packages"]];
var S={tab:"overview",sev:"",patch:"",kev:false,sort:"recent",page:1,q:"",nq:"",src:"",kq:"",kpage:1,ransom:false,xv:"kev",wpage:1,rows:[],tk:0,epss:{}};
function $(i){return document.getElementById(i)}
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})}
function safeUrl(u){return /^https:\/\//.test(u||"")?u:""}
function enc(s){return encodeURIComponent(s||"")}
function ls(k,d){try{var v=localStorage.getItem(k);return v?JSON.parse(v):d}catch(e){return d}}
function lsSet(k,v){try{localStorage.setItem(k,JSON.stringify(v))}catch(e){}}
function tz(){try{return Intl.DateTimeFormat().resolvedOptions().timeZone||"UTC"}catch(e){return "UTC"}}
function fmt(s){if(!s)return "";var d=new Date(s);if(isNaN(d))return String(s);var o={year:"numeric",month:"short",day:"numeric",hour:"2-digit",minute:"2-digit",timeZoneName:"short"};try{o.timeZone=tz();return d.toLocaleString(undefined,o)}catch(e){o.timeZone="UTC";return d.toLocaleString("en-GB",o)}}
function fdate(s){if(!s)return "";var d=new Date(s.length===10?s+"T00:00:00Z":s);try{return d.toLocaleDateString(undefined,{year:"numeric",month:"short",day:"numeric",timeZone:s.length===10?"UTC":tz()})}catch(e){return s}}
function ago(s){var m=Math.round((Date.now()-new Date(s))/6e4);if(m<60)return m+"m ago";if(m<1440)return Math.round(m/60)+"h ago";return Math.round(m/1440)+"d ago"}
function ic(k){return '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="'+ICO[k]+'"/></svg>'}
async function api(p){var j=await dataApi(p);if(j&&j.error&&p.indexOf("/api/cve/")!==0)throw new Error(j.error);return j}
// theme
function applyTheme(){var t=ls("theme","");if(t)document.documentElement.setAttribute("data-theme",t);else document.documentElement.removeAttribute("data-theme")}
applyTheme();
$("th").onclick=function(){var cur=document.documentElement.getAttribute("data-theme")||(matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light");lsSet("theme",cur==="dark"?"light":"dark");applyTheme()};
// watchlist and flags
function W(){return ls("watch",[])}
function setW(a){lsSet("watch",a)}
function wmatch(c){var t=((c.title||"")+" "+(c.affected||"")+" "+(c.description||"")).toLowerCase();return W().some(function(w){return w.toLowerCase().split(/\s+/).every(function(x){return t.indexOf(x)>=0})})}
function nkey(n){return n.url||n.title}
function flags(){var a=ls("cvef",[]),b=ls("cvef_bak",[]),seen={},out=[];a.concat(b).forEach(function(n){var k=nkey(n);if(!seen[k]){seen[k]=1;out.push(n)}});return out}
function saveFlags(f){lsSet("cvef",f);lsSet("cvef_bak",f)}
try{if(navigator.storage&&navigator.storage.persist)navigator.storage.persist()}catch(e){}
// shared renderers
function sevB(c){return '<span class="b s-'+esc(c.severity)+'">'+esc(c.severity)+(c.cvss?" "+esc(c.cvss):"")+'</span>'}
function patchB(c){return c.patch==="Available"?'<span class="b ok">Patch available</span>':c.patch==="None yet"?'<span class="b no">No patch yet</span>':'<span class="b">Patch unknown</span>'}
function epssB(id){return '<span data-ep="'+esc(id)+'"></span>'}
function epssHtml(e){if(!e)return "";var v=e.e*100,cls=v>=10?"e-hi":v>=1?"e-md":"";return '<span class="b '+cls+'" title="Probability of exploitation in the next 30 days (FIRST EPSS)">EPSS '+(v>=1?v.toFixed(1):v.toFixed(2))+'%</span>'}
function cveCard(c,i){return '<div class="card cve" data-sev="'+esc(c.severity)+'" data-i="'+i+'"><div class="cve-h"><span class="mono">'+esc(c.id)+'</span>'+sevB(c)+(c.kev?'<span class="b ex">Exploited</span>':'')+epssB(c.id)+patchB(c)+'<span class="b ty">'+esc(c.type)+'</span>'+(wmatch(c)?'<span class="b w">Watchlist</span>':'')+'<time>'+esc(fmt(c.published))+'</time></div><div class="cve-t">'+esc(c.title)+'</div><div class="cve-a"><span>Affects</span>'+esc(c.affected)+'</div><p class="cve-d">'+esc(c.description)+'</p></div>'}
async function hydrateEpss(rows){
 var ids=rows.map(function(c){return c.id}).filter(function(id){return !(id in S.epss)});
 for(var i=0;i<ids.length;i+=30){try{var r=await api("/api/epss?ids="+ids.slice(i,i+30).join(","));ids.slice(i,i+30).forEach(function(id){S.epss[id]=r[id]||null})}catch(e){}}
 document.querySelectorAll("[data-ep]").forEach(function(el){var e=S.epss[el.getAttribute("data-ep")];if(e)el.outerHTML=epssHtml(e)});
}
function pager(page,total,more,attr){
 attr=attr||"p";var h='<button class="chip" '+(page>1?'data-'+attr+'="'+(page-1)+'"':'disabled')+'>‹ Prev</button>';
 if(total!=null){var pages=Math.max(1,Math.ceil(total/25)),set={},last=0;[1,pages,page-1,page,page+1].forEach(function(x){if(x>=1&&x<=pages)set[x]=1});
  Object.keys(set).map(Number).sort(function(a,b){return a-b}).forEach(function(x){if(x-last>1)h+='<span class="stat">…</span>';h+='<button class="chip '+(x===page?"on":"")+'" data-'+attr+'="'+x+'">'+x.toLocaleString()+'</button>';last=x});
  h+='<button class="chip" '+(page<pages?'data-'+attr+'="'+(page+1)+'"':'disabled')+'>Next ›</button><span class="stat">'+total.toLocaleString()+' results</span>'+(pages>3&&attr==="p"?'<input type="number" id="pj" min="1" max="'+pages+'" placeholder="Go to page">':'');
 }else h+='<span class="stat">Page '+page+'</span><button class="chip" '+(more?'data-'+attr+'="'+(page+1)+'"':'disabled')+'>Next ›</button>';
 return '<div class="pg">'+h+'</div>'}
function head(t,s){return '<h1>'+t+'</h1><p class="sub">'+s+'</p>'}
function loading(n){var h="";for(var i=0;i<(n||4);i++)h+='<div class="sk" style="margin-bottom:10px"></div>';return h}
function setView(h){$("view").innerHTML=h}
function nav(){var wc=W().length;$("nav").innerHTML=TABS.map(function(t){return '<button class="nav '+(S.tab===t[0]?"on":"")+'" data-t="'+t[0]+'">'+ic(t[0])+t[1]+(t[0]==="watch"&&wc?'<span class="cnt" style="background:var(--acs);color:var(--ac)">'+wc+'</span>':'')+'</button>'}).join("")}
// views
async function vOverview(tk){
 setView(head("Overview","Today’s vulnerabilities, exploitation activity and headlines at a glance.")+loading(3));
 var o=await api("/api/overview"),wl=W(),wc=null;
 if(wl.length){try{wc=(await api("/api/watch?days=7&t="+enc(wl.join("|")))).total}catch(e){}}
 if(tk!==S.tk)return;
 var by={},tot=0;o.last24.forEach(function(x){by[x.sev]=x.c;tot+=x.c});
 var h=head("Overview","Today’s vulnerabilities, exploitation activity and headlines at a glance.")+'<div class="kpis">'+
  '<div class="card kpi" data-t="new"><div class="l">New CVEs · 24h</div><div class="v">'+tot.toLocaleString()+'</div><div class="s">'+(by[1]||0)+' high · '+(by[2]||0)+' medium</div></div>'+
  '<div class="card kpi k-crit" data-go="crit"><div class="l">Critical · 24h</div><div class="v">'+(by[0]||0)+'</div><div class="s">CVSS 9.0 and above</div></div>'+
  '<div class="card kpi k-kev" data-t="exploited"><div class="l">Newly exploited · 7 days</div><div class="v">'+o.kevNew7+'</div><div class="s">Added to CISA KEV</div></div>'+
  '<div class="card kpi k-w" data-t="watch"><div class="l">Watchlist · 7 days</div><div class="v">'+(wl.length?(wc==null?"–":wc):"–")+'</div><div class="s">'+(wl.length?wl.length+" watched term"+(wl.length>1?"s":""):"Add products you use")+'</div></div></div>';
 h+='<div class="g2"><div class="card"><div class="ch"><h2>Newly exploited</h2><a href="#exploited">CISA KEV →</a></div>'+(o.kevLatest.map(function(k){var nw=(Date.now()-new Date(k.added+"T00:00:00Z"))<8*864e5;return '<div class="li" data-cve="'+esc(k.id)+'"><div class="m"><div class="t">'+esc(k.vendor+" "+k.product)+'</div><div class="x"><span class="mono">'+esc(k.id)+'</span> · '+esc(k.name)+'</div></div>'+(nw?'<span class="b ex">New</span>':'')+(k.ransom?'<span class="b no">Ransomware</span>':'')+'<span class="x">'+esc(fdate(k.added))+'</span></div>'}).join("")||'<div class="empty">Loading the catalog…</div>')+'</div>';
 h+='<div class="card"><div class="ch"><h2>Highest exploit likelihood</h2><a href="#exploited" data-xv="epss">EPSS →</a></div>'+(o.epssTop.map(function(e){var v=e.epss*100;return '<div class="li" data-cve="'+esc(e.id)+'"><div class="m"><div class="t">'+esc(e.cve?e.cve.title:(e.kev?e.kev.name:e.id))+'</div><div class="x"><span class="mono">'+esc(e.id)+'</span>'+(e.kev?' · <b style="color:var(--crit)">Exploited</b>':'')+'</div><div class="bar"><i style="width:'+Math.max(2,v).toFixed(1)+'%"></i></div></div><span class="mono" style="color:var(--high)">'+v.toFixed(1)+'%</span></div>'}).join("")||'<div class="empty">No EPSS scores are available right now.</div>')+'</div></div>';
 h+='<div class="g2"><div class="card"><div class="ch"><h2>Today’s brief</h2><a href="#brief">Read →</a></div><div class="pad">'+(o.brief?'<div class="t" style="font-weight:600;margin-bottom:6px">'+esc(o.brief.title)+'</div><div style="color:var(--mu);font-size:14px">'+esc(o.brief.overview)+'</div>':'<div class="empty">The brief is generated daily at 00:00 UTC.</div>')+'</div></div>';
 h+='<div class="card"><div class="ch"><h2>Latest headlines</h2><a href="#news">All news →</a></div>'+(o.news.map(function(n){return '<div class="li" data-u="'+esc(safeUrl(n.url))+'"><div class="m"><div class="t">'+esc(n.title)+'</div><div class="x">'+esc(n.source)+' · '+esc(ago(n.published))+'</div></div></div>'}).join("")||'<div class="empty">No headlines yet.</div>')+'</div></div>';
 setView(h);
}
async function vCves(tk){
 if(!$("cvl")){setView(head("All CVEs","Every CVE published in the last 6 months, newest first. Live from NVD.")+'<div class="bar2"><label class="search">'+ic("lookup")+'<input id="q" placeholder="Search products, keywords or a CVE ID" value="'+esc(S.q)+'"></label><div class="seg" id="sortseg"></div></div><div class="bar2" id="fl"></div><div id="cvl"></div>')}
 $("sortseg").innerHTML=[["recent","Most recent"],["sev","Severity"]].map(function(x){return '<button data-so="'+x[0]+'" class="'+(S.sort===x[0]?"on":"")+'">'+x[1]+'</button>'}).join("");
 function ch(arr,at,cur){return arr.map(function(x){return '<button class="chip '+(cur===x?"on":"")+'" data-'+at+'="'+x+'">'+(x||"All")+'</button>'}).join("")}
 $("fl").innerHTML='<div class="chips"><span class="lbl">Severity</span>'+ch(["","Critical","High","Medium","Low"],"s",S.sev)+'</div><button class="chip '+(S.kev?"on":"")+'" data-kevt="1">Exploited only</button>';
 $("cvl").innerHTML=loading(5);
 if(DS.waiting)$("cvl").innerHTML='<div class="note">Waiting for NVD. It allows 5 requests every 30 seconds, so this can take a few seconds.</div>'+loading(5);
 var r=await api("/api/cves?sev="+enc(S.sev)+"&kev="+(S.kev?1:"")+"&sort="+S.sort+"&q="+enc(S.q)+"&page="+S.page);
 if(tk!==S.tk)return;S.rows=r.rows;
 $("cvl").innerHTML=(r.note?'<div class="note">'+esc(r.note)+'</div>':'')+(S.sort==="sev"?'<div class="note">Severity order applies to the CVEs on this page.</div>':'')+(r.rows.length?'<div class="list">'+r.rows.map(cveCard).join("")+'</div>'+pager(S.page,r.total,r.more):'<div class="empty">No CVEs match these filters.</div>');
 hydrateEpss(r.rows);
}
async function vNew(tk){
 setView(head("New CVEs","Published in the last 48 hours, grouped by severity with the highest scores first.")+loading(5));
 var r=await api("/api/new");if(tk!==S.tk)return;S.rows=r.rows;var cur="",h="";
 r.rows.forEach(function(c,i){if(c.severity!==cur){cur=c.severity;h+='<h2 style="margin:18px 0 10px">'+esc(cur)+'</h2>'}h+=cveCard(c,i)});
 setView(head("New CVEs","Published in the last 48 hours, grouped by severity with the highest scores first.")+(r.total>150?'<div class="note">Showing the top 150 of '+r.total.toLocaleString()+' CVEs published in the last 48 hours.</div>':'')+(h?'<div class="list">'+h+'</div>':'<div class="empty">No new CVEs in the last 48 hours yet.</div>'));
 hydrateEpss(r.rows);
}
async function vExploited(tk){
 var top=head("Exploited","Vulnerabilities attackers are using now (CISA KEV), and those most likely to be exploited next (FIRST EPSS).")+'<div class="bar2"><div class="seg">'+[["kev","Known exploited (CISA KEV)"],["epss","Highest EPSS"]].map(function(x){return '<button data-xv="'+x[0]+'" class="'+(S.xv===x[0]?"on":"")+'">'+x[1]+'</button>'}).join("")+'</div></div>';
 if(S.xv==="epss"){
  setView(top+loading(4));var e=await api("/api/epsstop");if(tk!==S.tk)return;
  setView(top+'<div class="note">Top CVE-'+esc(e.year||"")+' vulnerabilities by EPSS: the estimated probability of exploitation in the next 30 days. Updated daily.</div><div class="card">'+((e.items||[]).map(function(x){var v=x.epss*100;return '<div class="li" data-cve="'+esc(x.id)+'"><div class="m"><div class="t">'+esc(x.cve?x.cve.title:(x.kev?x.kev.name:x.id))+'</div><div class="x"><span class="mono">'+esc(x.id)+'</span>'+(x.cve?' · '+esc(x.cve.affected):'')+(x.kev?' · <b style="color:var(--crit)">Exploited</b>':'')+'</div><div class="bar"><i style="width:'+Math.max(2,v).toFixed(1)+'%"></i></div></div><div style="text-align:right"><div class="mono" style="color:var(--high)">'+v.toFixed(1)+'%</div><div class="x">top '+(100-x.pct*100).toFixed(2)+'%</div></div></div>'}).join("")||'<div class="empty">No EPSS scores are available right now.</div>')+'</div>');
  return;
 }
 if(!$("kvl"))setView(top+'<div class="bar2"><label class="search">'+ic("lookup")+'<input id="kq" placeholder="Search vendor, product or CVE ID" value="'+esc(S.kq)+'"></label><button class="chip '+(S.ransom?"on":"")+'" data-rans="1">Used in ransomware</button></div><div id="kvl"></div>');
 $("kvl").innerHTML=loading(4);
 var r=await api("/api/kev?q="+enc(S.kq)+"&ransom="+(S.ransom?1:"")+"&page="+S.kpage);if(tk!==S.tk)return;
 $("kvl").innerHTML=(r.meta?'<div class="note">CISA catalog: '+(r.meta.count||0).toLocaleString()+' known exploited vulnerabilities · last updated '+esc(fdate(r.meta.released))+'. US federal agencies must remediate by the due date.</div>':'')+(r.rows.length?'<div class="list">'+r.rows.map(function(k){var nw=(Date.now()-new Date(k.added+"T00:00:00Z"))<8*864e5;return '<div class="card cve" data-sev="Critical" data-cve="'+esc(k.id)+'"><div class="cve-h"><span class="mono">'+esc(k.id)+'</span>'+(nw?'<span class="b ex">New</span>':'')+(k.ransom?'<span class="b no">Ransomware</span>':'')+epssB(k.id)+'<time>Added '+esc(fdate(k.added))+'</time></div><div class="cve-t">'+esc(k.name)+'</div><div class="cve-a"><span>Affects</span>'+esc(k.vendor+" "+k.product)+'</div><p class="cve-d">'+esc(k.descr)+'</p><p class="cve-d" style="margin-top:4px"><b>Action:</b> '+esc(k.action)+' <b>Due:</b> '+esc(fdate(k.due))+'</p></div>'}).join("")+'</div>'+pager(S.kpage,r.total,false,"kp"):'<div class="empty">No matching entries.</div>');
 hydrateEpss(r.rows.map(function(k){return {id:k.id}}));
}
async function vWatch(tk){
 var wl=W(),sug=["Microsoft","Fortinet","Cisco","Ivanti","Palo Alto","WordPress","Apache","Linux kernel","VMware","Citrix"].filter(function(x){return wl.indexOf(x)<0}).slice(0,8);
 var top=head("Watchlist","Products and vendors you care about. Matching CVEs are highlighted everywhere and listed here, newest first.")+'<div class="card pad" style="margin-bottom:14px"><div class="bar2" style="margin-bottom:10px"><label class="search">'+ic("watch")+'<input id="wi" placeholder="Add a product, vendor or keyword, e.g. FortiOS"></label><button class="btn" id="wa">Add</button></div><div class="chips">'+(wl.map(function(w,i){return '<span class="wt">'+esc(w)+'<button data-wr="'+i+'" title="Remove">×</button></span>'}).join("")||'<span class="stat">Nothing watched yet. Try:</span>')+(sug.length?'<span class="stat" style="margin-left:8px">Suggestions:</span>'+sug.map(function(s){return '<button class="chip" data-ws="'+esc(s)+'">+ '+esc(s)+'</button>'}).join(""):'')+'</div><p class="stat" style="margin:10px 0 0">Saved on this device only.</p></div><div id="wl"></div>';
 setView(top);
 if(!wl.length){$("wl").innerHTML='<div class="empty">Add something above to see matching CVEs.</div>';return}
 $("wl").innerHTML='<div class="note">Searching NVD for each watched term. NVD allows 5 requests every 30 seconds, so the first search can take a minute. Results are kept for 30 minutes.</div>'+loading(4);
 var r=await api("/api/watch?t="+enc(wl.join("|"))+"&page="+S.wpage);if(tk!==S.tk)return;S.rows=r.rows;
 $("wl").innerHTML=r.rows.length?'<div class="list">'+r.rows.map(cveCard).join("")+'</div>'+pager(S.wpage,r.total,r.more,"wp"):'<div class="empty">No CVEs match your watchlist yet.</div>';
 hydrateEpss(r.rows);
}
async function vNews(tk,flagged){
 var src=flagged?null:await api("/api/sources");
 var items=flagged?flags():await api("/api/news?q="+enc(S.nq)+"&src="+enc(S.src));if(tk!==S.tk)return;S.news=items;
 var fl=flags(),h=flagged?head("Flagged","Articles you’ve flagged. They’re kept permanently on this device."):head("News","The latest security news and government advisories from the past day, going further back on quiet days such as weekends.")+'<div class="bar2"><label class="search">'+ic("lookup")+'<input id="nq" placeholder="Search headlines" value="'+esc(S.nq)+'"></label><select id="src" class="ib" style="padding:8px 10px"><option value="">All sources</option>'+(src.all||src.feeds).map(function(f){return '<option'+(S.src===f?" selected":"")+'>'+esc(f)+'</option>'}).join("")+'</select></div>';
 h+=items.length?'<div class="list">'+items.map(function(n){var k=nkey(n),on=fl.some(function(x){return nkey(x)===k});return '<div class="card pad" style="cursor:pointer" data-u="'+esc(safeUrl(n.url))+'"><div class="cve-h"><span class="b src">'+esc(n.source)+'</span><time style="margin-left:0">'+esc(fmt(n.published))+'</time><button class="flag '+(on?"on":"")+'" data-f="'+esc(k)+'">'+(on?"⚑ Flagged":"⚐ Flag")+'</button></div><div class="cve-t">'+esc(n.title)+'</div><p class="cve-d">'+esc(n.summary)+'</p></div>'}).join("")+'</div>':'<div class="empty">'+(flagged?"No flagged articles yet. Use Flag on a news item to keep it here.":"No recent news matches.")+'</div>';
 if(src){var st=src.status||{},bad=src.feeds.filter(function(f){return st[f]&&st[f].err}),okc=src.feeds.filter(function(f){return st[f]&&st[f].ok&&!st[f].err}).length;h+='<p class="srcs">'+okc+' of '+src.feeds.length+' sources updated'+(bad.length?' · unavailable: '+bad.map(function(f){return esc(f)+" ("+esc(st[f].err)+")"}).join(", "):'')+'. Feeds are re-read every 15 minutes.</p>'}
 setView(h);
}
// The shared brief is the default. People who connect their own AI can also write one on demand.
function briefHtml(b,by){
 var links=(b.links||[]).filter(function(l){return safeUrl(l.url)});
 return '<article class="card art"><h1>'+esc(b.title)+'</h1><p class="sub">Generated '+esc(fmt(b.generated))+(by?' by '+esc(by):'')+' from the latest security news</p>'+(b.err?'<div class="note">The AI summary couldn’t be generated this time, so this brief lists the top headlines instead. It tries again at the next daily refresh.</div>':'')+'<p style="font-size:16px">'+esc(b.overview)+'</p>'+b.events.map(function(e){var f=e.from||[];return '<h3>'+esc(e.heading)+'</h3>'+(f.length?'<p class="sub" style="margin:0 0 8px">'+(f.length>1?'Reported by '+f.slice(0,-1).map(esc).join(", ")+' and '+esc(f[f.length-1]):'Reported by '+esc(f[0])+'. No second source found today')+'</p>':'')+(e.paragraphs||[]).map(function(p){return '<p>'+esc(p)+'</p>'}).join("")}).join("")+(links.length?'<h3>Sources and links</h3><ol>'+links.map(function(l){return '<li><a href="'+esc(l.url)+'" target="_blank" rel="noopener noreferrer">'+esc(l.title||l.url)+'</a></li>'}).join("")+'</ol>':'')+'<p class="cve-d" style="margin-top:18px">Written by AI from the linked sources. Check the sources before acting.</p></article>'}
function aiPanel(){
 var c=S.ai||loadCfg()||{provider:"ollama",model:"",key:"",remember:false};S.ai=c;var p=PROVIDERS[c.provider],list=S.aiModels||(c.model?[c.model]:[]);
 var st='width:100%;padding:9px 12px';
 return '<details class="card pad" id="aid" style="max-width:760px;margin-top:14px"'+(S.aiOpen?" open":"")+'><summary style="cursor:pointer;font-weight:600">Use your own AI (optional)</summary>'+
 '<p class="cve-d" style="-webkit-line-clamp:unset">Write a brief whenever you like with an AI you already have. The headlines go straight from this device to that service. Paid services may charge you for each brief.</p>'+
 '<div class="kv"><label for="aip">Service</label><select id="aip" class="ib" style="'+st+'">'+Object.keys(PROVIDERS).map(function(k){return '<option value="'+k+'"'+(k===c.provider?" selected":"")+'>'+esc(PROVIDERS[k].name)+'</option>'}).join("")+'</select>'+
 (p.key?'<label for="aik">API key</label><input id="aik" type="password" class="ib" style="'+st+'" autocomplete="off" spellcheck="false" value="'+esc(c.key||"")+'"><span></span><label style="font-size:13px"><input type="checkbox" id="air"'+(c.remember?" checked":"")+'> Remember on this device. Leave this off on a shared computer.</label>':'')+
 '<label for="aim">Model</label><select id="aim" class="ib" style="'+st+'">'+(list.length?list.map(function(m){return '<option'+(m===c.model?" selected":"")+'>'+esc(m)+'</option>'}).join(""):'<option value="">Load the list first</option>')+'</select></div>'+
 '<div class="bar2" style="margin-bottom:0"><button class="btn g" id="ail">Load models</button><button class="btn" id="aig">Write my brief</button><button class="ib" id="aix">Forget my AI</button></div><div id="aie" role="status">'+(S.aiMsg?'<p class="'+(S.aiBad?"err":"cve-d")+'" style="-webkit-line-clamp:unset">'+esc(S.aiMsg)+'</p>':'')+'</div>'+
 (c.provider==="ollama"?'<p class="cve-d" style="-webkit-line-clamp:unset">Ollama is free and keeps everything on this computer. Set its OLLAMA_ORIGINS setting to <span class="mono">'+esc(location.origin)+'</span>, then restart Ollama. Don’t use *, which would let any website use it.</p>':'')+'</details>'}
async function vBrief(tk){
 setView(loading(3));var own=ls("ownbrief",null),b=null;try{b=await api("/api/brief")}catch(e){if(!own)b=null}if(tk!==S.tk)return;
 if(own&&!Array.isArray(own.events))own=null;
 var mine=own&&S.bv!=="shared",cur=mine?own:b;
 setView((own?'<div class="seg" style="margin-bottom:14px"><button data-bv="mine" class="'+(mine?"on":"")+'">My brief</button><button data-bv="shared" class="'+(mine?"":"on")+'">Daily brief</button></div>':'')+(cur&&cur.events?briefHtml(cur,mine?own.by:""):head("Daily brief","")+'<div class="empty">The brief is generated daily at 00:00 UTC.</div>')+aiPanel());
}
function aiRead(){var c=S.ai||{};c={provider:$("aip").value,key:$("aik")?$("aik").value.trim():"",model:$("aim").value,remember:!!($("air")&&$("air").checked)};S.ai=c;return c}
function aiShow(m,bad){S.aiMsg=m;S.aiBad=bad;S.aiOpen=true;var el=$("aid");if(el)el.outerHTML=aiPanel()}
async function aiRun(job,wait){
 if(S.aiBusy)return;S.aiBusy=true;var c=aiRead();aiShow(wait);["ail","aig","aix"].forEach(function(i){if($(i))$(i).disabled=true});
 try{await job(c)}catch(e){aiShow(e.message,true)}finally{S.aiBusy=false;["ail","aig","aix"].forEach(function(i){if($(i))$(i).disabled=false})}
}
document.addEventListener("click",function(e){
 var t=e.target.closest("[data-bv],#ail,#aig,#aix");if(!t)return;
 if(t.dataset.bv){S.bv=t.dataset.bv;show();return}
 if(t.id==="ail")aiRun(async function(c){S.aiModels=await models(c);if(S.aiModels.indexOf(c.model)<0)c.model=S.aiModels[0];saveCfg(c);aiShow(S.aiModels.length+" models found. Choose one, then write your brief.")},"Loading models…");
 if(t.id==="aig")aiRun(async function(c){var b=await ownBrief(c,await api("/api/news"));saveCfg(c);lsSet("ownbrief",b);S.bv="mine";S.aiMsg="";S.aiOpen=false;if(S.tab==="brief"){show();window.scrollTo(0,0)}},"Writing your brief. This can take a minute or two…");
 if(t.id==="aix"){forget();try{localStorage.removeItem("ownbrief")}catch(x){}S.ai=null;S.aiModels=null;aiShow("Your key, model choice and brief were removed from this device.");show()}
});
document.addEventListener("change",function(e){if(e.target.id==="aip"){S.ai={provider:e.target.value,model:"",key:"",remember:false};S.aiModels=null;aiShow("")}});
function triAns(t){return ls("triv_"+t.at,{})}
async function vTrivia(tk){
 var t=S.trivia||await api("/api/trivia");if(tk!==S.tk)return;S.trivia=t;
 if(!t||!t.qs){setView(head("Trivia","")+'<div class="empty">Today’s questions are generated daily at 00:00 UTC.</div>');return}
 var A=triAns(t),done=Object.keys(A).length,score=0;t.qs.forEach(function(q,i){if(A[i]===q.answer)score++});
 setView(head("Trivia","Five new cybersecurity and networking questions every day.")+'<div class="note">'+done+' of '+t.qs.length+' answered'+(done?' · score '+score+'/'+done:'')+'</div><div class="list">'+t.qs.map(function(q,i){var a=A[i];return '<div class="card q"><div class="h">'+(i+1)+'. '+esc(q.question)+'</div>'+q.options.map(function(o,j){return '<button class="opt '+(a===undefined?"":j===q.answer?"ok":j===a?"bad":"")+'" data-q="'+i+'" data-o="'+j+'" '+(a===undefined?"":"disabled")+'>'+esc(o)+'</button>'}).join("")+(a===undefined?"":'<p class="cve-d" style="-webkit-line-clamp:unset;margin-top:10px"><b>'+(a===q.answer?"Correct.":"Not quite.")+'</b> '+esc(q.explanation)+'</p>')+'</div>'}).join("")+'</div>');
}
function kpi(l,v,s,c){return '<div class="card kpi st '+(c||"")+'"><div class="l">'+l+'</div><div class="v">'+v+'</div><div class="s">'+s+'</div></div>'}
function pct(a,b){return b?Math.round(a*100/b)+"%":"–"}
function hbars(rows,cls){var m=Math.max.apply(null,rows.map(function(r){return r.c}).concat([1]));return rows.map(function(r){return '<div class="hb"><span class="hl" title="'+esc(r.n)+'">'+esc(r.n)+'</span><span class="ht"><i class="'+(cls||"")+'" style="width:'+Math.max(1,r.c/m*100).toFixed(1)+'%"></i></span><span class="hv">'+r.c.toLocaleString()+'</span></div>'}).join("")}
var SVN=["Critical","High","Medium","Low","Unknown"];
function lgd(names,cls){return '<div class="lg">'+names.map(function(n,i){return '<span><i class="'+cls[i]+'"></i>'+n+'</span>'}).join("")+'</div>'}
async function vTrends(tk){
 var H=head("Trends","How recent vulnerabilities break down, counted live from NVD and CISA KEV.");
 setView(H+loading(3));var t=await api("/api/trends");if(tk!==S.tk)return;
 if(t&&t.pending)setTimeout(function(){if(tk===S.tk)show()},8000);
 if(!t||!t.weeks||!t.weeks.length){setView(H+'<div class="note">Counting CVEs per week from NVD. NVD allows 5 requests every 30 seconds, so the first count takes about 2 minutes. It is kept on this device afterwards.</div>'+loading(3));return}
 var wk=t.weeks,tot=0,ch=0,mx=1;
 wk.forEach(function(w){var s=0;w.c.forEach(function(x){s+=x});w.s=s;tot+=s;ch+=w.c[0]+w.c[1];if(s>mx)mx=s});
 var full=wk.slice(0,-1),avg=0;full.forEach(function(w){avg+=w.s});avg=full.length?Math.round(avg/full.length):0;
 var pa=0,pt=0,ps=[[0,0,0],[0,0,0],[0,0,0],[0,0,0]];Object.keys(t.patch||{}).forEach(function(k){var p=k.split("|"),n=t.patch[k];pt+=n;if(p[1]==="0")pa+=n;if(+p[0]<4)ps[+p[0]][+p[1]]+=n});
 var h=H+'<div class="kpis">'+kpi("CVEs in "+wk.length+" weeks",tot.toLocaleString(),"published on NVD")+kpi("Average per week",avg.toLocaleString(),"full weeks only")+kpi("Critical or high",pct(ch,tot),"of all CVEs","k-crit")+kpi("Patch or fix listed",pct(pa,pt),"last 48 hours","k-ok")+'</div>';
 h+='<div class="card pad" style="margin-bottom:14px"><h2>New CVEs per week, by severity</h2><div class="chart">'+wk.map(function(w,i){var last=i===wk.length-1,lab=new Date(w.w*1000).toLocaleDateString(undefined,{day:"numeric",month:"short",timeZone:"UTC"});
  return '<div class="wcol" title="Week of '+lab+(last?" (so far)":"")+": "+w.s.toLocaleString()+' CVEs&#10;'+SVN.map(function(n,j){return n+": "+w.c[j]}).join("&#10;")+'"><div class="wbar'+(last?" now":"")+'" style="height:'+(w.s/mx*100).toFixed(1)+'%">'+w.c.map(function(c,j){return c?'<i class="sg s'+j+'" style="flex:'+c+'"></i>':""}).join("")+'</div><span>'+(i%4===0?lab:"")+'</span></div>'}).join("")+'</div>'+lgd(SVN,["s0","s1","s2","s3","s4"])+'<p class="stat" style="margin:8px 0 0">The last bar is the current week so far. Hover or tap a bar for its breakdown.</p><p class="stat tip" style="margin:4px 0 0;color:var(--tx)"></p></div>';
 h+='<div class="g2"><div class="card pad"><h2 style="margin-bottom:8px">Most common incident types · last 48 hours</h2>'+hbars((t.types||[]).filter(function(r){return r.n!=="Other vulnerability"}).slice(0,8))+(function(){var o=(t.types||[]).filter(function(r){return r.n==="Other vulnerability"})[0];return o?'<p class="stat" style="margin:8px 0 0">'+o.c.toLocaleString()+' CVEs don’t fit a named type and aren’t shown.</p>':""})()+'</div><div class="card pad"><h2 style="margin-bottom:8px">Most affected vendors · last 48 hours</h2>'+hbars((t.vendors||[]).map(function(r){return {n:r.n.length<=3?r.n.toUpperCase():r.n,c:r.c}}).slice(0,10),"v")+'<p class="stat" style="margin:8px 0 0">Only CVEs that name an affected product.</p></div></div>';
 var km=1;(t.kev||[]).forEach(function(m){if(m.c>km)km=m.c});
 h+='<div class="g2"><div class="card pad"><h2>Added to CISA KEV per month</h2><div class="chart sm">'+(t.kev||[]).map(function(m){var lab=new Date(m.m+"-01T00:00:00Z").toLocaleDateString(undefined,{month:"short",timeZone:"UTC"});return '<div class="wcol" title="'+lab+": "+m.c+' added, '+(m.r||0)+' used in ransomware"><div class="wbar" style="height:'+(m.c/km*100).toFixed(1)+'%"><i class="sg s1" style="flex:'+(m.c-(m.r||0))+'"></i>'+(m.r?'<i class="sg s0" style="flex:'+m.r+'"></i>':"")+'</div><span>'+lab+'</span></div>'}).join("")+'</div>'+lgd(["Known exploited","Also used in ransomware"],["s1","s0"])+'<p class="stat tip" style="margin:6px 0 0;color:var(--tx)">Hover or tap a bar for its numbers.</p></div>';
 h+='<div class="card pad"><h2 style="margin-bottom:10px">Patch availability by severity · last 48 hours</h2>'+ps.map(function(r,i){var s=r[0]+r[1]+r[2];return '<div class="hb"><span class="hl">'+SVN[i]+'</span><span class="pb">'+(s?[["pa",r[0],"Patch available"],["pn",r[1],"No patch yet"],["pu",r[2],"Unknown"]].map(function(x){return x[1]?'<i class="'+x[0]+'" style="flex:'+x[1]+'" title="'+x[2]+": "+x[1].toLocaleString()+" ("+pct(x[1],s)+')"></i>':""}).join(""):"")+'</span><span class="hv">'+pct(r[0],s)+'</span></div>'}).join("")+lgd(["Patch available","No patch yet","Unknown"],["pa","pn","pu"])+'</div></div>';
 h+=(t.pending?'<div class="note">Still counting '+t.pending+' week'+(t.pending>1?'s':'')+' from NVD. The chart fills in as they arrive.</div>':'')+'<p class="srcs">Weekly counts from NVD by CVSS v3 severity (Unknown means no v3 score yet). Incident types, vendors and patch availability cover the '+(t.recent||0).toLocaleString()+' CVEs published in the last 48 hours. Exploited per month from CISA KEV. Updated '+esc(fmt(t.at))+'.</p>';
 setView(h);
}
function vLookup(){setView(head("Lookup","Look up any CVE, including ones older than 6 months.")+'<div class="bar2"><label class="search">'+ic("lookup")+'<input id="lq" placeholder="e.g. CVE-2024-3094"></label><button class="btn" id="lb">Look up</button></div><div id="lr"></div>')}
// detail drawer
async function openCve(c,id){
 $("dr").classList.add("o");$("drp").innerHTML=loading(3);
 try{if(!c)c=await api("/api/cve/"+id);else{try{var full=await api("/api/cve/"+c.id);if(full&&!full.error)c=Object.assign({},c,{description:(full.description||"").length>(c.description||"").length?full.description:c.description,refs:full.refs,kevInfo:full.kevInfo})}catch(e2){}}}catch(e){$("drp").innerHTML='<div class="err">'+esc(e.message)+'</div>';return}
 if(c.error){$("drp").innerHTML='<button class="ib" id="drx">Close</button><div class="err">'+esc(id+": "+c.error)+'</div>';return}
 var k=c.kevInfo;if(c.kev&&!k){try{var kr=await api("/api/kev?q="+enc(c.id));k=kr.rows.filter(function(x){return x.id===c.id})[0]}catch(e){}}
 if(!(c.id in S.epss)){try{var er=await api("/api/epss?ids="+c.id);S.epss[c.id]=er[c.id]||null}catch(e){}}
 var e=S.epss[c.id],prod=(c.affected||"").split(";")[0].split(" <")[0].trim();
 $("drp").innerHTML='<div class="cve-h" style="margin-bottom:10px"><span class="mono" style="font-size:16px">'+esc(c.id)+'</span>'+sevB(c)+(c.kev?'<span class="b ex">Exploited</span>':'')+epssHtml(e)+'<span class="grow"></span><button class="ib" id="drx">Close</button></div><h1 style="font-size:20px">'+esc(c.title)+'</h1>'+
 (k?'<div class="callout ex"><b>Actively exploited.</b> Added to CISA KEV on '+esc(fdate(k.added))+(k.ransom?'. Known use in ransomware campaigns':'')+'.<br>'+esc(k.action)+' Due '+esc(fdate(k.due))+'.</div>':'')+
 '<p>'+esc(c.description)+'</p><div class="kv"><span>Affects</span><span>'+esc(c.affected)+'</span><span>Patch</span><span>'+esc(c.patch)+(c.patchInfo?' — '+(safeUrl(c.patchInfo)?'<a href="'+esc(c.patchInfo)+'" target="_blank" rel="noopener noreferrer">patch or advisory</a>':esc(c.patchInfo)):'')+'</span><span>Type</span><span>'+esc(c.type)+'</span><span>Published</span><span>'+esc(fmt(c.published))+'</span>'+(e?'<span>EPSS</span><span>'+(e.e*100).toFixed(2)+'% chance of exploitation in 30 days (higher than '+(e.p*100).toFixed(1)+'% of CVEs)</span>':'')+(c.vector?'<span>Vector</span><span class="mono" style="font-weight:400;word-break:break-all">'+esc(c.vector)+'</span>':'')+(c.cwe?'<span>Weakness</span><span>'+esc(c.cwe)+'</span>':'')+'</div>'+
 ((c.packages||[]).length?'<h2 style="margin:16px 0 6px">Affected packages (OSV)</h2><ul>'+c.packages.map(function(p){return '<li>'+esc(p.ecosystem)+': <span class="mono">'+esc(p.name)+'</span>'+(p.fixed.length?' · fixed in '+esc(p.fixed.join(", ")):'')+'</li>'}).join("")+'</ul>':'')+(c.source==='CVE.org'?'<div class="note">NVD hasn’t analysed this CVE yet, so these details come from the CVE.org record.</div>':'')+
 ((c.refs||[]).length?'<h2 style="margin:16px 0 6px">References</h2><ul>'+c.refs.map(function(u){return '<li style="word-break:break-all"><a href="'+esc(u)+'" target="_blank" rel="noopener noreferrer">'+esc(u)+'</a></li>'}).join("")+'</ul>':'')+
 '<div class="bar2" style="margin-top:18px"><a class="btn" href="https://nvd.nist.gov/vuln/detail/'+enc(c.id)+'" target="_blank" rel="noopener noreferrer">View on NVD</a>'+(prod&&prod!=="Not specified"&&W().indexOf(prod)<0?'<button class="btn g" data-ws="'+esc(prod)+'">Watch '+esc(prod.length>30?prod.slice(0,30)+"…":prod)+'</button>':'')+'</div>';
}
function closeDr(){$("dr").classList.remove("o")}
// status line
function status(){var w=DS.waiting;$("st").textContent=(navigator.onLine===false?"Offline · showing saved data":"Live data from NVD, CISA KEV, FIRST EPSS and OSV")+(w?" · waiting for NVD ("+w+" queued)":"")}
// routing
var VIEWS={overview:vOverview,trends:vTrends,breaches:vBreaches,cves:vCves,new:vNew,exploited:vExploited,watch:vWatch,news:function(tk){return vNews(tk,false)},brief:vBrief,trivia:vTrivia,flag:function(tk){return vNews(tk,true)},lookup:vLookup,packages:vPackages};
async function show(){var tk=++S.tk;nav();try{await VIEWS[S.tab](tk)}catch(e){if(tk===S.tk)setView('<div class="err">Couldn’t load this view: '+esc(e.message)+'</div>')}}
function go(t){if(!VIEWS[t])t="overview";S.tab=t;if(location.hash!=="#"+t)history.replaceState(null,"","#"+t);setView("");window.scrollTo(0,0);show()}
window.addEventListener("hashchange",function(){var t=location.hash.slice(1);if(t!==S.tab)go(t)});
function addWatch(v){v=(v||"").trim().slice(0,40);if(v.length<2)return;var a=W();if(a.map(function(x){return x.toLowerCase()}).indexOf(v.toLowerCase())<0&&a.length<15){a.push(v);setW(a)}S.wpage=1}
document.addEventListener("click",function(ev){
 var t=ev.target.closest("[data-t],[data-go],[data-s],[data-so],[data-p],[data-pt],[data-kevt],[data-f],[data-q],[data-xv],[data-kp],[data-rans],[data-wp],[data-bp],[data-wr],[data-ws],[data-cve],[data-u],[data-i],#lb,#wa,#drx,#drc,#rf");
 if(!t)return;var d=t.dataset;
 if(t.tagName==="A"&&!d.xv)return;
 if(d.f!==undefined){ev.stopPropagation();var fl=flags(),k=d.f,ix=-1;fl.forEach(function(x,n){if(nkey(x)===k)ix=n});if(ix>=0)fl.splice(ix,1);else{var n=(S.news||[]).filter(function(x){return nkey(x)===k})[0];if(n)fl.unshift(n)}saveFlags(fl);show();return}
 if(d.ws!==undefined){addWatch(d.ws);if(S.tab==="watch")show();else{t.outerHTML='<span class="b w">Watching</span>';nav()}return}
 if(d.wr!==undefined){var a=W();a.splice(+d.wr,1);setW(a);S.wpage=1;show();return}
 if(d.t){go(d.t);return}
 if(d.go==="crit"){S.sev="Critical";S.sort="recent";S.page=1;S.q="";go("cves");return}
 if(d.xv){ev.preventDefault();S.xv=d.xv;if(S.tab!=="exploited")go("exploited");else{setView("");show()}return}
 if(d.so){S.sort=d.so;S.page=1;show();return}
 if(d.s!==undefined){S.sev=d.s;S.page=1;show();return}
 if(d.pt!==undefined){S.patch=d.pt;S.page=1;show();return}
 if(d.kevt){S.kev=!S.kev;S.page=1;show();return}
 if(d.rans){S.ransom=!S.ransom;S.kpage=1;setView("");show();return}
 if(d.p){S.page=+d.p;window.scrollTo(0,0);show();return}
 if(d.kp){S.kpage=+d.kp;window.scrollTo(0,0);show();return}
 if(d.wp){S.wpage=+d.wp;window.scrollTo(0,0);show();return}
 if(d.bp){S.bpage=+d.bp;window.scrollTo(0,0);show();return}
 if(d.q!==undefined){var tq=S.trivia,A=triAns(tq);if(A[d.q]===undefined){A[d.q]=+d.o;lsSet("triv_"+tq.at,A)}show();return}
 if(t.id==="wa"){addWatch($("wi").value);show();return}
 if(t.id==="lb"){lookupGo();return}
 if(t.id==="drx"||t.id==="drc"){closeDr();return}
 if(t.id==="rf"){if(S.cool)return;S.cool=1;t.disabled=true;var n=30;t.textContent="Refresh (30s)";var iv=setInterval(function(){n--;if(n<=0){clearInterval(iv);S.cool=0;t.disabled=false;t.textContent="Refresh"}else t.textContent="Refresh ("+n+"s)"},1000);S.trivia=null;setView("");refresh().then(show);status();return}
 if(d.i!==undefined){openCve(S.rows[+d.i]);return}
 if(d.cve){openCve(null,d.cve);return}
 if(d.u){window.open(d.u,"_blank","noopener,noreferrer");return}
});
document.addEventListener("click",function(e){var c=e.target.closest(".wcol");if(!c)return;var p=c.closest(".card").querySelector(".tip");if(p)p.textContent=(c.getAttribute("title")||"").split("\n").join(" · ");document.querySelectorAll(".wcol.sel").forEach(function(x){x.classList.remove("sel")});c.classList.add("sel")});
function cnum(n){n=+n||0;return n>=1e9?(n/1e9).toFixed(1)+"B":n>=1e6?(n/1e6).toFixed(1)+"M":n>=1e4?Math.round(n/1e3)+"K":n.toLocaleString()}
async function vBreaches(tk){
 var top=head("Data breaches","Breaches recently added to Have I Been Pwned, newest first. Updated daily.");
 if(!$("bl"))setView(top+'<div class="note">Want to know if your own email is in a breach? Check it at <a href="https://haveibeenpwned.com/" target="_blank" rel="noopener noreferrer">haveibeenpwned.com</a>.</div><div id="bk"></div><div class="bar2"><label class="search">'+ic("lookup")+'<input id="bq" placeholder="Search by company, website or data type, e.g. passwords" value="'+esc(S.bq||"")+'"></label></div><div id="bl"></div>');
 $("bl").innerHTML=loading(4);
 var r=await api("/api/breaches?q="+enc(S.bq||"")+"&page="+(S.bpage||1));if(tk!==S.tk)return;
 var l=r.last30||{};
 $("bk").innerHTML='<div class="kpis">'+kpi("Added in last 30 days",(l.n||0).toLocaleString(),"new breaches")+kpi("Accounts exposed",cnum(l.a),"in those breaches","k-crit")+kpi("Largest breach",cnum(l.m),"accounts, last 30 days","k-kev")+kpi("Tracked",(r.total||0).toLocaleString(),"breaches added in the last year")+'</div>';
 $("bl").innerHTML=r.rows.length?'<div class="list">'+r.rows.map(function(b){var cls=(b.classes||"").split("|").filter(function(x){return x});
  return '<div class="card cve" data-sev="'+(b.cnt>=1e6?"Critical":b.cnt>=1e5?"High":"Medium")+'" data-u="https://haveibeenpwned.com/Breach/'+enc(b.name)+'"><div class="cve-h"><span class="b src">'+esc(b.domain||"No website")+'</span>'+(b.verified?'':'<span class="b">Unverified</span>')+(b.fab?'<span class="b">Likely fabricated</span>':'')+(b.spam?'<span class="b">Spam list</span>':'')+'<time>Added '+esc(fdate((b.adate||"").slice(0,10)))+'</time></div><div class="cve-t">'+esc(b.title)+'</div><div class="cve-a"><span>Exposed</span>'+(b.cnt||0).toLocaleString()+' accounts · breached '+esc(fdate(b.bdate))+'</div>'+(cls.length?'<div class="chips" style="margin-top:8px">'+cls.slice(0,8).map(function(c){return '<span class="b ty">'+esc(c)+'</span>'}).join("")+(cls.length>8?'<span class="b">+'+(cls.length-8)+' more</span>':'')+'</div>':'')+'<p class="cve-d">'+esc(b.descr)+'</p></div>'}).join("")+'</div>'+pager(S.bpage||1,r.total,false,"bp"):'<div class="empty">'+(S.bq?"No breaches match.":"No breaches loaded right now.")+'</div>';
}
function lookupGo(){var id=($("lq").value||"").trim().toUpperCase();if(!/^CVE-\d{4}-\d{4,}$/.test(id)){$("lr").innerHTML='<div class="err">Enter an ID like CVE-2024-3094.</div>';return}openCve(null,id)}
var deb;
document.addEventListener("input",function(e){var id=e.target.id,v=e.target.value;clearTimeout(deb);
 if(id==="q")deb=setTimeout(function(){S.q=v;S.page=1;show()},350);
 else if(id==="nq")deb=setTimeout(function(){S.nq=v;show().then(function(){var el=$("nq");if(el){el.focus();el.setSelectionRange(v.length,v.length)}})},350);
 else if(id==="kq")deb=setTimeout(function(){S.kq=v;S.kpage=1;show()},350);
 else if(id==="bq")deb=setTimeout(function(){S.bq=v;S.bpage=1;show()},350)});
document.addEventListener("change",function(e){if(e.target.id==="src"){S.src=e.target.value;show()}});
document.addEventListener("keydown",function(e){if(e.key==="Escape")closeDr();if(e.key!=="Enter")return;var id=e.target.id;
 if(id==="lq")lookupGo();if(id==="wi"){addWatch(e.target.value);show()}
 if(id==="pj"){S.page=Math.max(1,parseInt(e.target.value)||1);window.scrollTo(0,0);show()}});
go(location.hash.slice(1)||"overview");status();onStatus(status);window.addEventListener("online",status);window.addEventListener("offline",status);

// ---- Packages tab: open-source package advisories from OSV
function vPackages(tk){
 var eco=S.peco||"npm";
 setView(head("Packages","Check an open-source package for known vulnerabilities (OSV.dev covers npm, PyPI, Maven, Go, NuGet and more).")+'<div class="card pad" style="margin-bottom:14px"><div class="bar2" style="margin-bottom:0"><select id="pe" class="ib" style="padding:8px 10px">'+ECOSYSTEMS.map(function(x){return '<option'+(x===eco?" selected":"")+'>'+esc(x)+'</option>'}).join("")+'</select><label class="search">'+ic("packages")+'<input id="pn" placeholder="Package name, e.g. lodash" value="'+esc(S.pname||"")+'"></label><label class="search" style="flex:0 1 160px;min-width:120px"><input id="pv" placeholder="Version (optional)" value="'+esc(S.pver||"")+'"></label><button class="btn" id="pb">Check</button></div></div><div id="pr"></div>');
 if(S.pname)pkgGo(tk);
}
async function pkgGo(tk){
 var el=$("pr");if(!el)return;el.innerHTML=loading(3);
 try{
  var r=await api("/api/packages?eco="+enc(S.peco||"npm")+"&name="+enc(S.pname)+"&version="+enc(S.pver||""));if(tk!==S.tk||!$("pr"))return;
  $("pr").innerHTML=(r.rows.length?'<div class="note">'+r.total+' known '+(r.total===1?"vulnerability":"vulnerabilities")+' for '+esc(S.pname)+(S.pver?" "+esc(S.pver):"")+', newest first.</div><div class="list">'+r.rows.map(function(v){return '<div class="card cve" data-sev="'+esc(v.severity)+'" data-u="'+esc(v.url)+'"><div class="cve-h"><span class="mono">'+esc(v.id)+'</span><span class="b s-'+esc(v.severity)+'">'+esc(v.severity)+'</span>'+(v.cve?'<button class="chip" data-cve="'+esc(v.cve)+'">'+esc(v.cve)+'</button>':'')+(v.fixed.length?'<span class="b ok">Fixed in '+esc(v.fixed.join(", "))+'</span>':'<span class="b no">No fix listed</span>')+'<time>'+esc(fdate((v.published||"").slice(0,10)))+'</time></div><div class="cve-t">'+esc(v.summary||v.id)+'</div>'+(v.details&&v.details!==v.summary?'<p class="cve-d">'+esc(v.details)+'</p>':'')+'</div>'}).join("")+'</div>':'<div class="empty">No known vulnerabilities for '+esc(S.pname)+(S.pver?" "+esc(S.pver):"")+' in '+esc(S.peco||"npm")+'. Check the spelling: names are exact.</div>');
 }catch(e){if($("pr"))$("pr").innerHTML='<div class="err">Couldn’t check this package: '+esc(e.message)+'</div>'}
}
function pkgSubmit(){S.peco=$("pe").value;S.pname=($("pn").value||"").trim();S.pver=($("pv").value||"").trim();if(!S.pname){$("pr").innerHTML='<div class="err">Enter a package name.</div>';return}pkgGo(S.tk)}
document.addEventListener("click",function(e){if(e.target.id==="pb")pkgSubmit()});
document.addEventListener("keydown",function(e){if(e.key==="Enter"&&(e.target.id==="pn"||e.target.id==="pv"))pkgSubmit()});

// ---- install as an app, and work offline
var deferredInstall=null;
window.addEventListener("beforeinstallprompt",function(e){e.preventDefault();deferredInstall=e;$("inst").hidden=false});
window.addEventListener("appinstalled",function(){deferredInstall=null;$("inst").hidden=true});
$("inst").addEventListener("click",function(){if(!deferredInstall)return;deferredInstall.prompt();deferredInstall.userChoice.finally(function(){deferredInstall=null;$("inst").hidden=true})});
if("serviceWorker" in navigator&&location.protocol==="https:")navigator.serviceWorker.register("sw.js").catch(function(){});
