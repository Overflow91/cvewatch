// Offline support: the app files are cached on install and served cache-first.
// Data from NVD, KEV, EPSS, OSV and HIBP is cached by data.js, so it isn't handled here.
// The relay's /api/ answers are network-first with the last good copy as the offline fallback.
var VERSION="cvew-shell-v1";
var SHELL=["./","index.html","app.js","data.js","cvemap.js","manifest.webmanifest","icon.svg","icon-192.png","icon-512.png"];
self.addEventListener("install",function(e){e.waitUntil(caches.open(VERSION).then(function(c){return c.addAll(SHELL)}).then(function(){return self.skipWaiting()}))});
self.addEventListener("activate",function(e){e.waitUntil(caches.keys().then(function(ks){return Promise.all(ks.filter(function(k){return k.indexOf("cvew-shell-")===0&&k!==VERSION}).map(function(k){return caches.delete(k)}))}).then(function(){return self.clients.claim()}))});
self.addEventListener("fetch",function(e){
 var u=new URL(e.request.url);
 if(e.request.method!=="GET"||u.origin!==location.origin)return;
 if(u.pathname.indexOf("/api/")===0){
  e.respondWith(fetch(e.request).then(function(r){if(r.ok){var c=r.clone();caches.open(VERSION+"-api").then(function(x){x.put(e.request,c)})}return r}).catch(function(){return caches.match(e.request).then(function(r){return r||Response.error()})}));
  return;
 }
 if(e.request.mode==="navigate"){e.respondWith(fetch(e.request).catch(function(){return caches.match("index.html")}));return}
 e.respondWith(caches.match(e.request).then(function(r){return r||fetch(e.request)}));
});
