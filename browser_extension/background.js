const API="http://127.0.0.1:5000/api";
const state={scanned:0,blocked:0};
chrome.storage.local.get(["scanned","blocked"],x=>{state.scanned=x.scanned||0;state.blocked=x.blocked||0;});
function save(){chrome.storage.local.set(state);}
function isHttp(u){return /^https?:\/\//i.test(u||"")}
async function check(details){
 if(details.frameId!==0||!isHttp(details.url)||details.url.startsWith("http://127.0.0.1:5000"))return;
 try{
  const res=await fetch(API+"/scan",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url:details.url})});
  const d=await res.json(); state.scanned++; if(d.verdict==="Phishing"){state.blocked++;save();const target=chrome.runtime.getURL("blocked.html")+"?url="+encodeURIComponent(details.url);chrome.tabs.update(details.tabId,{url:target});}else save();
 }catch(e){console.warn("PhishGuard backend unavailable",e);}
}
chrome.webNavigation.onCommitted.addListener(check);
