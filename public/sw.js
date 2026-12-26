// Offline support: the app files are cached on install and served from the cache straight away,
// then refreshed in the background (stale-while-revalidate), so a new deploy reaches users on their
// next visit without having to bump VERSION for every change.
// Data from NVD, KEV, EPSS, OSV and HIBP is cached by data.js, so it isn't handled here.
// The relay's /api/ answers are network-first with the last good copy as the offline fallback.
var VERSION="zerobrief-shell-v3",API=VERSION+"-api";
var SHELL=["./","index.html","app.js","data.js","ai.js","cvemap.js","manifest.webmanifest","icon.svg","icon-192.png","icon-512.png"];
function put(name,req,res){if(res&&res.ok&&res.type==="basic"){var c=res.clone();caches.open(name).then(function(x){return x.put(req,c)}).catch(function(){})}return res}
self.addEventListener("install",function(e){e.waitUntil(caches.open(VERSION).then(function(c){return c.addAll(SHELL)}).then(function(){return self.skipWaiting()}))});
// Remove caches from older versions only (keeps this version's shell and API caches).
self.addEventListener("activate",function(e){e.waitUntil(caches.keys().then(function(ks){return Promise.all(ks.filter(function(k){return k.indexOf("zerobrief-shell-")===0&&k!==VERSION&&k!==API}).map(function(k){return caches.delete(k)}))}).then(function(){return self.clients.claim()}))});
self.addEventListener("fetch",function(e){
 var req=e.request,u=new URL(req.url);
 if(req.method!=="GET"||u.origin!==location.origin)return;
 if(u.pathname.indexOf("/api/")===0){
  e.respondWith(fetch(req).then(function(r){return put(API,req,r)}).catch(function(){return caches.match(req,{cacheName:API}).then(function(r){return r||Response.error()})}));
  return;
 }
 if(req.mode==="navigate"){e.respondWith(fetch(req).then(function(r){return put(VERSION,"index.html",r)}).catch(function(){return caches.match("index.html",{cacheName:VERSION})}));return}
 e.respondWith(caches.match(req,{cacheName:VERSION}).then(function(hit){
  var net=fetch(req).then(function(r){return put(VERSION,req,r)});
  if(hit){e.waitUntil(net.catch(function(){}));return hit}
  return net;
 }));
});
