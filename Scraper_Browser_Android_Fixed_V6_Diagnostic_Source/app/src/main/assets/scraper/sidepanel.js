const PRODUCTS = new Set(["Scraper Tools V1", "BantuSaku Scraper Pro"]);

// Escape text before inserting it into innerHTML.
// Message Center uses this for Owner-supplied title/body/date values.
function escapeHtml(value){
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

const $=id=>document.getElementById(id);

let apiModalBusy=false;
let runUiActive=false;
let featureLocks={scrape:{locked:false,message:""},activity:{locked:false,message:""}};
let featureLockKnown=false;
let lastLicenseActive=false;
let autoRefreshInProgress=false;
let lastAutoRefreshAt=0;
let autoRefreshAttempts=0;
let messageState={items:[],dismissed:new Set(),pollTimer:null,stickyId:null,seen:new Set(),streamController:null,streamRunning:false,streamRetryTimer:null,streamBackoff:1000,streamGeneration:0};

function showApiModal(title="API belum terdeteksi", text="Session API pada tab Chrome aktif belum terdeteksi. Silakan refresh halaman lalu coba lagi.", hint="Pastikan Anda sudah login di cco-work-agent.bantusaku.id."){
  const modal=$("apiModal"); if(!modal)return;
  $("apiModalTitle").textContent=title;
  $("apiModalText").textContent=text;
  $("apiModalHint").textContent=hint;
  modal.hidden=false;
}
function hideApiModal(){ const modal=$("apiModal"); if(modal) modal.hidden=true; }

async function findSessionTab(preferredTabId=null){
  try{
    const r=await new Promise(resolve=>chrome.runtime.sendMessage({type:"GET_CCO_TABS",preferredTabId},resolve));
    let tabs=r?.tabs||[];
    if(!tabs.length){
      const active=await new Promise(resolve=>chrome.runtime.sendMessage({type:"GET_ACTIVE_TAB"},resolve));
      if(active?.tab?.id) tabs=[active.tab];
      else {
        // Android's native browser has one managed CCO WebView. Use the native
        // active-WebView fallback (sentinel -1) instead of treating a missing
        // Chrome-style tab record as proof that the browser does not exist.
        tabs=[{id:-1,url:"",title:"Android active CCO WebView",isCco:true}];
      }
    }

    // Do not depend on the currently focused Chrome window. Iterate through
    // every open CCO tab, including tabs in other Chrome windows, and prefer
    // one where the content script is alive and auth is available. This keeps
    // detection stable when the user switches windows or another application.
    const ordered=[...tabs].sort((a,b)=>{
      const score=t=>Number(t.id===preferredTabId)*4+Number(t.hasAuth)*2;
      return score(b)-score(a);
    });
    let contentFallback=null;
    for(const tab of ordered){
      if(!tab?.id) continue;
      let content=false;
      try{ const pong=await chrome.tabs.sendMessage(tab.id,{type:"PING"}); content=!!pong?.ok; }catch(_){}
      if(!content) continue;
      if(!contentFallback) contentFallback=tab;
      let auth=tab.hasAuth;
      try{
        let a=await new Promise(resolve=>chrome.runtime.sendMessage({type:"GET_AUTH_HEADERS",tabId:tab.id},resolve));
        auth=!!(a?.session||(a?.headers&&Object.keys(a.headers).length));
        if(!auth){
          await new Promise(resolve=>chrome.tabs.sendMessage(tab.id,{type:"DISCOVER_AUTH"},resolve));
          await new Promise(resolve=>setTimeout(resolve,250));
          a=await new Promise(resolve=>chrome.runtime.sendMessage({type:"GET_AUTH_HEADERS",tabId:tab.id},resolve));
          auth=!!(a?.session||(a?.headers&&Object.keys(a.headers).length));
          if(!auth){
            const discovered=await new Promise(resolve=>chrome.tabs.sendMessage(tab.id,{type:"DISCOVER_AUTH"},resolve));
            if(discovered?.headers&&Object.keys(discovered.headers).length){
            await new Promise(resolve=>chrome.runtime.sendMessage({type:"SET_AUTH_HEADERS",tabId:tab.id,headers:discovered.headers},resolve));
              auth=true;
            }
          }
        }
      }catch(_){}
      if(auth) return {...tab,hasAuth:true};
    }
    return contentFallback || ordered[0] || null;
  }catch(_){ return null; }
}

async function inspectSession(){
  const tab=await findSessionTab();
  const result={tab,site:false,content:false,api:false,diagnostic:null};
  if(!tab?.id)return result;
  result.site=true;
  try{ const pong=await chrome.tabs.sendMessage(tab.id,{type:"PING"}); result.content=!!pong?.ok; }catch(_){ result.content=false; }
  if(!result.content) return result;
  try{
    let r=await new Promise(resolve=>chrome.runtime.sendMessage({type:"GET_AUTH_HEADERS",tabId:tab.id},resolve));
    result.diagnostic=r?{host:r.host||"",cookieNames:r.cookieNames||[],headerNames:r.headerNames||[],injected:!!r.injected,pageReady:!!r.pageReady}:null;
    result.api=!!(r?.ok&&(r.session||(r.headers&&Object.keys(r.headers).length)));
    if(!result.api){
      await new Promise(resolve=>chrome.tabs.sendMessage(tab.id,{type:"DISCOVER_AUTH"},resolve));
      await new Promise(resolve=>setTimeout(resolve,250));
      r=await new Promise(resolve=>chrome.runtime.sendMessage({type:"GET_AUTH_HEADERS",tabId:tab.id},resolve));
      result.diagnostic=r?{host:r.host||"",cookieNames:r.cookieNames||[],headerNames:r.headerNames||[],injected:!!r.injected,pageReady:!!r.pageReady}:result.diagnostic;
      result.api=!!(r?.ok&&(r.session||(r.headers&&Object.keys(r.headers).length)));
      if(!result.api){
        const discovered=await new Promise(resolve=>chrome.tabs.sendMessage(tab.id,{type:"DISCOVER_AUTH"},resolve));
        if(discovered?.headers&&Object.keys(discovered.headers).length){
        await new Promise(resolve=>chrome.runtime.sendMessage({type:"SET_AUTH_HEADERS",tabId:tab.id,headers:discovered.headers},resolve));
          result.api=true;
        }
      }
    }
  }catch(_){ result.api=false; }
  return result;
}

async function inspectActiveTab(){
  return inspectSession();
}

async function checkApiConnection(showPopup=false){
  if(apiModalBusy)return false;
  const state=await inspectActiveTab();
  const ready=state.site && state.content && state.api;
  const notice=$("siteNotice");
  if(ready){
    autoRefreshAttempts=0;
    if(notice){ notice.classList.remove("session-warning"); notice.classList.add("session-ok"); notice.textContent="CCO terhubung. API/session terdeteksi dan siap digunakan."; }
    return true;
  }

  // Only reload when the content script itself is missing. If the script is
  // present but no API/auth session is visible, treat it as logged-out/expired
  // and never auto-reload the CCO login page (which can amplify WAF checks).
  if(state.site && !state.content && state.tab?.id && !runUiActive && !autoRefreshInProgress &&
     autoRefreshAttempts < 2 && Date.now()-lastAutoRefreshAt > 180000){
    lastAutoRefreshAt=Date.now();
    autoRefreshAttempts++;
    autoRefreshInProgress=true;
    apiModalBusy=true;
    if(notice){
      notice.classList.remove("session-ok");
      notice.classList.add("session-warning");
      notice.textContent=`Koneksi CCO belum siap. Tools mencoba refresh otomatis (${autoRefreshAttempts}/3)...`;
    }
    try{
      await chrome.tabs.reload(state.tab.id);
      $("status").textContent="Koneksi CCO sedang dipulihkan. Tunggu halaman selesai dimuat...";
      setTimeout(async()=>{
        autoRefreshInProgress=false;
        apiModalBusy=false;
        await checkApiConnection(false);
      },6000);
    }catch(_){
      autoRefreshInProgress=false;
      apiModalBusy=false;
      if(notice) notice.textContent="Refresh otomatis gagal. Periksa tab CCO dan koneksi internet.";
    }
    return false;
  }
  if(notice && !autoRefreshInProgress){
    notice.classList.remove("session-ok"); notice.classList.add("session-warning");
    notice.textContent=state.site && state.content && !state.api
      ? `Sesi/API belum terkonfirmasi. Host: ${state.diagnostic?.host||"tidak diketahui"}; cookie names: ${(state.diagnostic?.cookieNames||[]).join(", ")||"tidak terbaca"}; auth headers: ${(state.diagnostic?.headerNames||[]).join(", ")||"tidak ada"}; scraper injected: ${state.diagnostic?.injected?"ya":"tidak"}; halaman selesai: ${state.diagnostic?.pageReady?"ya":"tidak"}. Nilai rahasia tidak ditampilkan.`
      : (state.site
        ? (autoRefreshAttempts>=2 ? "Koneksi extension belum pulih. Periksa tab CCO dan refresh manual bila diperlukan." : "Extension belum terhubung ke halaman CCO. Tools hanya akan mencoba memulihkan koneksi extension, bukan sesi login.")
        : "Buka dan login ke cco-work-agent.bantusaku.id pada salah satu tab Chrome. Tab aktif tidak harus menjadi sumber session.");
  }
  if(showPopup){
    if(!state.site) showApiModal("Tab belum siap","Buka dan login ke cco-work-agent.bantusaku.id pada salah satu tab Chrome sebelum menjalankan scraper.","Setelah halaman terbuka dan login, klik Coba Lagi.");
    else if(!state.content) showApiModal("Session belum siap","Extension belum terhubung ke halaman aktif. Refresh halaman agar extension terpasang kembali.","Klik REFRESH HALAMAN, tunggu halaman selesai dimuat, lalu coba lagi.");
    else if(!state.api) showApiModal("API belum terdeteksi","Extension belum menangkap session/API request dari halaman aktif. Refresh halaman untuk memuat ulang session.","Pastikan Anda sudah login dan tunggu halaman selesai dimuat sebelum scrape.");
  }
  return false;
}

async function refreshActivePage(){
  const tab=await findSessionTab();
  // A negative sentinel asks the Android bridge to reload its native active
  // browser WebView; a Chrome tab id is not required in this Android app.
  const targetId=tab?.id ?? -1;
  lastAutoRefreshAt=Date.now();
  autoRefreshInProgress=false;
  apiModalBusy=true;
  try{
    const refreshed=await chrome.tabs.reload(targetId);
    if(refreshed?.ok===false) throw new Error(refreshed.error||"Perintah refresh ditolak");
    hideApiModal();
    $("status").textContent="Halaman CCO sedang di-refresh. Tunggu sampai selesai dimuat...";
    setTimeout(async()=>{ apiModalBusy=false; await checkApiConnection(false); },2500);
  }catch(_){
    apiModalBusy=false;
    showApiModal("Refresh gagal","Halaman sumber session tidak dapat di-refresh otomatis. Silakan refresh tab CCO secara manual.","Setelah selesai, klik Coba Lagi.");
  }
}

function showActivationAlert(title,text,type="error"){
  const box=$("activationAlert");
  if(!box)return;
  $("activationAlertTitle").textContent=title;
  $("activationAlertText").textContent=text;
  box.className=`activation-alert ${type}`;
  box.hidden=false;
}
function hideActivationAlert(){
  const box=$("activationAlert");
  if(box)box.hidden=true;
}
function explainActivationError(raw){
  const s=String(raw||"").toLowerCase();
  if(!s)return["Aktivasi gagal","Server tidak memberikan pesan error. Coba lagi."];
  if(s.includes("not found")||s.includes("invalid")||s.includes("license not found")||s.includes("unknown license"))
    return["License tidak ditemukan","Periksa kembali License Key yang Anda masukkan."];
  if(s.includes("expired")||s.includes("expire"))
    return["License sudah expired","License ini sudah melewati masa aktif. Gunakan license yang masih aktif."];
  if(s.includes("revoked")||s.includes("disabled")||s.includes("suspended"))
    return["License dinonaktifkan","License ini sudah di-revoke atau dinonaktifkan oleh server."];
  if(s.includes("device")&&(s.includes("mismatch")||s.includes("bound")||s.includes("different")||s.includes("limit")))
    return["Device tidak cocok","License sudah terikat ke device lain atau batas device telah tercapai."];
  if(s.includes("network")||s.includes("fetch")||s.includes("failed to fetch")||s.includes("offline")||s.includes("timeout"))
    return["Server tidak dapat dihubungi","Periksa koneksi internet dan pastikan License Server sedang online."];
  if(s.includes("401")||s.includes("403")||s.includes("unauthorized")||s.includes("forbidden"))
    return["Akses ditolak","License Server menolak permintaan aktivasi. Periksa konfigurasi server."];
  if(s.includes("500")||s.includes("502")||s.includes("503"))
    return["Server sedang bermasalah","Coba lagi beberapa saat lagi. Jika berulang, periksa License Server."];
  return["Aktivasi gagal",String(raw).replace(/^error:\s*/i,"").slice(0,180)];
}


function applyFeatureLocks(){
  const scrape=featureLocks.scrape||{}, activity=featureLocks.activity||{};
  const scrapeLocked=!featureLockKnown||!!scrape.locked;
  const activityLocked=!featureLockKnown||!!activity.locked;
  if($("menuScrape"))$("menuScrape").disabled=!lastLicenseActive||scrapeLocked;
  if($("menuActivity"))$("menuActivity").disabled=!lastLicenseActive||activityLocked;
  if($("start"))$("start").disabled=!lastLicenseActive||scrapeLocked;
  if($("activityRefresh"))$("activityRefresh").disabled=activityLocked||activityBusy;
  const scrapeBadge=$("menuScrape")?.querySelector(".lock-mini");
  const activityBadge=$("menuActivity")?.querySelector(".lock-mini");
  if(scrapeBadge){scrapeBadge.hidden=!scrapeLocked;scrapeBadge.textContent="LOCKED";}
  if(activityBadge){activityBadge.hidden=!activityLocked;activityBadge.textContent="LOCKED";}
  if(scrapeLocked && $("status"))$("status").textContent=scrape.message||(!featureLockKnown?"Status fitur belum berhasil diverifikasi ke server.":"Fitur Scrape sedang dikunci oleh Owner.");
  if(activityLocked && $("activityStatus"))$("activityStatus").textContent=activity.message||(!featureLockKnown?"Status fitur belum berhasil diverifikasi ke server.":"Fitur Aktivitas sedang dikunci oleh Owner.");
  if(activityLocked && $("activityView") && !$("activityView").hidden) showMenu(scrapeLocked?"license":"scrape");
  notifyFeatureLocksToContent();
}
async function notifyFeatureLocksToContent(){
  try{
    const state=await inspectSession();
    if(state?.tab?.id!=null && state.content){
      await chrome.tabs.sendMessage(state.tab.id,{type:"FEATURE_LOCKS_UPDATE",featureLocks,known:featureLockKnown});
    }
  }catch(_){}
}
function featureIsLocked(name){
  if(!featureLockKnown)return true;
  return !!featureLocks?.[name]?.locked;
}
function featureLockReason(name){
  const item=featureLocks?.[name]||{};
  return item.message||`Fitur ${name==="scrape"?"Scrape":"Aktivitas"} sedang dikunci oleh Owner.`;
}

function showMenu(name){
  $("licenseView").hidden = name !== "license";
  $("scrapeView").hidden = name !== "scrape";
  $("activityView").hidden = name !== "activity";
  $("menuLicense").classList.toggle("active", name === "license");
  $("menuScrape").classList.toggle("active", name === "scrape");
  $("menuActivity").classList.toggle("active", name === "activity");
}

function lockScrapeMenu(){
  $("menuLicense").hidden = false;
  $("menuTabs")?.classList.remove("licensed");
  $("menuScrape").disabled = true;
  $("menuActivity").disabled = true;
  stopMessagePolling();
  hideStickyMessage();
  showMenu("license");
}

function unlockScrapeMenu(){
  $("menuLicense").hidden = true;
  $("menuTabs")?.classList.add("licensed");
  $("menuScrape").disabled = false;
  $("menuActivity").disabled = false;
  startMessagePolling();
}

let hardwareId="";
let lastLicenseValidationAt=0;
let lastLicenseValidationOk=false;

// Extension-only device binding. No Windows agent/service is required.
// A random device ID is generated once and kept in chrome.storage.local.
// This is a browser-profile binding, not a true Windows hardware ID.
async function getHardwareId(){
  const key="device_binding_id";
  const saved=await chrome.storage.local.get([key]);
  if(saved[key]) return String(saved[key]).toUpperCase();
  const raw=crypto.randomUUID().replaceAll("-","").toUpperCase();
  const id="SCV4.1"+raw;
  await chrome.storage.local.set({[key]:id});
  return id;
}
async function getLicense(){
  const s=await chrome.storage.local.get(["license"]);
  return s.license||{};
}
async function serverStatus(key,hw){
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),10000);
  try{
    const r=await fetch(LICENSE_SERVER_URL+"/validate",{
      method:"POST",headers:{"content-type":"application/json"},
      body:JSON.stringify({license_key:key,hardware_id:hw,app_version:chrome.runtime.getManifest().version,product:"Scraper Tools V1"}),
      cache:"no-store",signal:controller.signal
    });
    let d={};try{d=await r.json()}catch(_){d={error:"Respons server tidak valid"}}
    if(!r.ok) throw new Error(d.error||d.message||`Server HTTP ${r.status}`);
    if(d.valid===false || d.active===false) throw new Error(d.error||d.message||"LICENSE_INVALID");
    if(!d.expires_at) throw new Error("LICENSE_RESPONSE_MISSING_EXPIRY");
    if(d.feature_locks?.features){
      featureLocks={
        scrape:{...(d.feature_locks.features.scrape||{})},
        activity:{...(d.feature_locks.features.activity||{})}
      };
      featureLockKnown=true;
    }else{
      featureLockKnown=false;
    }
    return d;
  }catch(e){
    if(e?.name==="AbortError") throw new Error("LICENSE_SERVER_TIMEOUT");
    throw e;
  }finally{clearTimeout(timer);}
}
function parseExpiry(value){
  if(!value) return null;
  const s=String(value);
  const d=new Date(s);
  if(Number.isNaN(d.getTime())) return null;
  // Server returns ISO timestamps; date-only values are treated as end-of-day local time.
  if(/^\d{4}-\d{2}-\d{2}$/.test(s)){
    const [y,m,day]=s.split("-").map(Number);
    return new Date(y,m-1,day,23,59,59,999);
  }
  return d;
}
function formatExpiry(value){
  const d=parseExpiry(value);
  if(!d) return value||"-";
  return d.toLocaleString("id-ID",{dateStyle:"medium",timeStyle:"short"});
}
async function licenseInfo(force=false){
  const lic=await getLicense();
  if(!lic.license_key) return {active:false,status:"BELUM AKTIF",expires:"-",expiresAt:null,days:null,key:"-",hw:hardwareId};
  const localEnd=parseExpiry(lic.expires_at);
  const cacheFresh=lastLicenseValidationOk && lastLicenseValidationAt && Date.now()-lastLicenseValidationAt<600000;
  if(!force && cacheFresh && localEnd && localEnd.getTime()>Date.now()){
    const days=Math.max(0,Math.ceil((localEnd.getTime()-Date.now())/86400000));
    return {active:true,status:"AKTIF",expires:formatExpiry(lic.expires_at),expiresAt:localEnd.toISOString(),days,key:lic.license_key,hw:hardwareId};
  }
  try{
    const d=await serverStatus(lic.license_key,hardwareId);
    const end=parseExpiry(d.expires_at), now=new Date();
    if(!end || end.getTime()<=Date.now()) throw new Error("LICENSE_EXPIRED");
    const days=Math.max(0,Math.ceil((end-now)/86400000));
    lastLicenseValidationAt=Date.now(); lastLicenseValidationOk=true;
    return {active:true,status:"AKTIF",expires:formatExpiry(d.expires_at),expiresAt:end.toISOString(),days,key:lic.license_key,hw:hardwareId};
  }catch(e){
    const msg=String(e.message||e);
    if(msg.toLowerCase().includes("expired")) return {active:false,status:"EXPIRED",expires:formatExpiry(lic.expires_at),expiresAt:parseExpiry(lic.expires_at)?.toISOString()||null,days:null,key:lic.license_key,hw:hardwareId};
    if(msg.includes("LICENSE_ALREADY_BOUND_TO_ANOTHER_PC") || msg.includes("HARDWARE_MISMATCH")) return {active:false,status:"DEVICE TIDAK COCOK",expires:formatExpiry(lic.expires_at),expiresAt:parseExpiry(lic.expires_at)?.toISOString()||null,days:null,key:lic.license_key,hw:hardwareId};
    if(msg.includes("REVOKED")||msg.toLowerCase().includes("revoke")) return {active:false,status:"REVOKED",expires:formatExpiry(lic.expires_at),expiresAt:parseExpiry(lic.expires_at)?.toISOString()||null,days:null,key:lic.license_key,hw:hardwareId};
    return {active:false,status:"SERVER TIDAK TERHUBUNG",expires:formatExpiry(lic.expires_at),expiresAt:parseExpiry(lic.expires_at)?.toISOString()||null,days:null,key:lic.license_key,hw:hardwareId};
  }
}
let headerLicenseExpiryAt=null;
function updateHeaderCountdown(){
  const el=$("headerLicenseDays"), header=$("licenseHeader");
  if(!el || !header) return;
  if(!headerLicenseExpiryAt){
    if(el.textContent==="") el.textContent="—";
    return;
  }
  const diff=new Date(headerLicenseExpiryAt).getTime()-Date.now();
  if(diff<=0){
    el.textContent="0 hari";
    header.classList.remove("expiring"); header.classList.add("expired");
    $("headerLicenseStatus").textContent="EXPIRED";
    $("headerLicenseExpiry").textContent="Masa aktif berakhir";
    return;
  }
  const totalMinutes=Math.floor(diff/60000);
  const days=Math.floor(totalMinutes/1440);
  const hours=Math.floor((totalMinutes%1440)/60);
  const mins=totalMinutes%60;
  el.textContent=days>0 ? `${days}h ${hours}j` : `${hours}j ${mins}m`;
  header.classList.toggle("expiring", days < 7);
}
setInterval(updateHeaderCountdown, 30000);


function messageTypeMeta(type){
  return ({info:{label:"ℹ INFORMASI",icon:"ℹ️"},update:{label:"↻ UPDATE",icon:"🔄"},warning:{label:"⚠ PERINGATAN",icon:"⚠️"},urgent:{label:"🚨 URGENT",icon:"🚨"}}[String(type||"info")]||{label:"ℹ INFORMASI",icon:"ℹ️"});
}
function formatMessageDate(v){
  if(!v)return "-"; const d=new Date(v); if(Number.isNaN(d.getTime()))return "-";
  return new Intl.DateTimeFormat("id-ID",{timeZone:"Asia/Jakarta",day:"2-digit",month:"short",year:"numeric",hour:"2-digit",minute:"2-digit",hour12:false}).format(d)+" WIB";
}
function updateMessageBadge(){}
function messageDebug(text){
  const el=$("messageDebug");
  if(el) el.textContent=text;
  console.debug("[Message Center]", text);
}

function showFloatingMessage(m){
  const host=$("floatingMessageStack"); if(!host||!m)return;
  const id=Number(m.id);
  if(id && messageState.seen.has(id))return;
  if(id)messageState.seen.add(id);
  const meta=messageTypeMeta(m.type);
  const el=document.createElement("article");
  el.className=`floating-message ${String(m.type||"info")}`;
  el.innerHTML=`<div class="floating-message-accent"></div><div class="floating-message-main"><div class="floating-message-top"><span class="message-type-pill">${meta.icon} ${meta.label}</span><span class="floating-message-source">OWNER</span></div><strong>${escapeHtml(m.title||"Pesan Owner")}</strong><div class="floating-message-body">${escapeHtml(m.body||"")}</div><small>${escapeHtml(formatMessageDate(m.created_at))}</small></div>`;
  host.appendChild(el);
  requestAnimationFrame(()=>el.classList.add("show"));
  const ttl=Math.max(4500,Math.min(Number(m.duration_seconds||8000),15000));
  setTimeout(()=>{el.classList.remove("show");setTimeout(()=>el.remove(),260)},ttl);
}

function renderMessageCenter(){
  const rows=messageState.items||[];
  for(const m of rows){
    if(Number(m.sticky)!==1) showFloatingMessage(m);
  }
  updateMessageBadge();
}
function showStickyMessage(m){
  const modal=$("stickyMessageModal"); if(!modal||!m)return;
  const meta=messageTypeMeta(m.type);
  $("stickyMessageType").textContent=`${meta.icon} ${meta.label} · WAJIB DIBACA`;
  $("stickyMessageTitle").textContent=m.title||"Pesan Owner";
  $("stickyMessageBody").textContent=m.body||"";
  $("stickyMessageTime").textContent=formatMessageDate(m.created_at);
  $("stickyMessageExpiry").textContent=m.expires_at?`Aktif s.d. ${formatMessageDate(m.expires_at)}`:"Tanpa expiry";
  modal.hidden=false; messageState.stickyId=Number(m.id);
}
function hideStickyMessage(){const modal=$("stickyMessageModal");if(modal)modal.hidden=true;messageState.stickyId=null;}
function applyClientMessages(messages,showSticky=true){
  messageState.items=Array.isArray(messages)?messages:[];
  messageDebug(`Terhubung • ${messageState.items.length} pesan aktif`);
  const sticky=messageState.items.find(m=>Number(m.sticky)===1);
  renderMessageCenter();
  if(showSticky&&sticky){
    const isNew=messageState.stickyId!==Number(sticky.id); if(isNew)showStickyMessage(sticky);
  }else if(!sticky){hideStickyMessage();}
  return messageState.items;
}

async function loadClientMessages(showSticky=true){
  const lic=await getLicense();
  if(!lic?.license_key || !hardwareId){ messageDebug("Menunggu license/device..."); return []; }
  let timer=null;
  try{
    const controller=new AbortController(); timer=setTimeout(()=>controller.abort(),7000);
    const r=await fetch(LICENSE_SERVER_URL+"/client/messages",{method:"POST",headers:{"content-type":"application/json","cache-control":"no-cache"},body:JSON.stringify({license_key:lic.license_key,hardware_id:hardwareId,tool:"Scraper Tools V5.1",version:chrome.runtime.getManifest().version}),cache:"no-store",signal:controller.signal});
    let d={}; try{d=await r.json()}catch(_){}
    if(!r.ok)throw new Error(d.error||d.message||`Message server HTTP ${r.status}`);
    return applyClientMessages(d.messages,showSticky);
  }catch(e){
    const msg=String(e?.message||e);
    if(String(e?.name)!=="AbortError") console.warn("Message Center:",msg);
    messageDebug("Fallback: "+msg);
    return messageState.items||[];
  }finally{if(timer)clearTimeout(timer);}
}

function stopMessageRealtime(){
  messageState.streamGeneration++;
  messageState.streamRunning=false;
  if(messageState.streamController){try{messageState.streamController.abort();}catch(_){} messageState.streamController=null;}
  if(messageState.streamRetryTimer){clearTimeout(messageState.streamRetryTimer);messageState.streamRetryTimer=null;}
  if(messageState.pollTimer){clearTimeout(messageState.pollTimer);messageState.pollTimer=null;}
}

function scheduleFallbackPoll(generation){
  if(messageState.pollTimer || generation!==messageState.streamGeneration) return;
  messageState.pollTimer=setTimeout(async()=>{
    messageState.pollTimer=null;
    if(generation!==messageState.streamGeneration)return;
    await loadClientMessages(true);
    if(generation===messageState.streamGeneration && !messageState.streamRunning) scheduleFallbackPoll(generation);
  },2000);
}

async function consumeMessageStream(generation){
  const lic=await getLicense();
  if(!lic?.license_key || !hardwareId)return false;
  const controller=new AbortController();
  messageState.streamController=controller;
  let response;
  try{
    response=await fetch(LICENSE_SERVER_URL+"/client/messages/stream",{
      method:"POST",
      headers:{"content-type":"application/json","accept":"text/event-stream","cache-control":"no-cache"},
      body:JSON.stringify({license_key:lic.license_key,hardware_id:hardwareId,tool:"Scraper Tools V5.1",version:chrome.runtime.getManifest().version}),
      cache:"no-store",
      signal:controller.signal
    });
    if(!response.ok)throw new Error(`Realtime server HTTP ${response.status}`);
    if(!response.body)throw new Error("Browser tidak mendukung streaming response");
    messageState.streamRunning=true;
    messageState.streamBackoff=1000;
    messageDebug("⚡ Realtime terhubung");

    const reader=response.body.getReader();
    const decoder=new TextDecoder();
    let buffer="";
    let eventName="message";
    let dataLines=[];
    const dispatch=()=>{
      if(!dataLines.length)return;
      const raw=dataLines.join("\n");
      dataLines=[];
      const name=eventName||"message";
      eventName="message";
      if(!raw)return;
      try{
        const payload=JSON.parse(raw);
        if(name==="messages" && generation===messageState.streamGeneration){
          applyClientMessages(payload.messages,true);
          messageDebug(`⚡ Realtime • ${Array.isArray(payload.messages)?payload.messages.length:0} pesan aktif`);
        }else if(name==="error"){
          console.warn("Message realtime error:",payload);
        }
      }catch(e){console.warn("Message realtime payload invalid",e);}
    };

    while(generation===messageState.streamGeneration){
      const {value,done}=await reader.read();
      if(done)break;
      buffer+=decoder.decode(value,{stream:true});
      const lines=buffer.split(/\r?\n/);
      buffer=lines.pop()||"";
      for(const line of lines){
        if(line===""){dispatch();continue;}
        if(line.startsWith(":"))continue;
        if(line.startsWith("event:")){eventName=line.slice(6).trim();continue;}
        if(line.startsWith("data:")){dataLines.push(line.slice(5).trimStart());continue;}
      }
    }
    if(buffer.trim()==="")dispatch();
    try{reader.releaseLock();}catch(_){}
    return true;
  }catch(e){
    if(e?.name!=="AbortError" && generation===messageState.streamGeneration) console.warn("Message realtime:",e);
    return false;
  }finally{
    messageState.streamRunning=false;
    if(messageState.streamController===controller)messageState.streamController=null;
  }
}

async function connectMessageRealtime(generation){
  if(generation!==messageState.streamGeneration)return;
  const ok=await consumeMessageStream(generation);
  if(generation!==messageState.streamGeneration)return;
  if(ok){
    messageState.streamRetryTimer=setTimeout(()=>{
      messageState.streamRetryTimer=null;
      connectMessageRealtime(generation);
    },150);
    return;
  }
  scheduleFallbackPoll(generation);
  const delay=Math.min(messageState.streamBackoff,8000);
  messageState.streamBackoff=Math.min(Math.round(messageState.streamBackoff*1.7),8000);
  messageState.streamRetryTimer=setTimeout(()=>{
    messageState.streamRetryTimer=null;
    connectMessageRealtime(generation);
  },delay);
}

function stopMessagePolling(){ stopMessageRealtime(); }

function startMessagePolling(){
  stopMessageRealtime();
  const generation=++messageState.streamGeneration;
  const poll=async()=>{
    if(generation!==messageState.streamGeneration)return;
    await loadClientMessages(true);
    if(generation!==messageState.streamGeneration)return;
    messageState.pollTimer=setTimeout(poll,60000);
  };
  messageDebug("Message Center • polling 60 detik");
  poll();
}

function dismissMessage(id){ return; }
async function restoreMessageDismissals(){ updateMessageBadge(); }

async function refreshLicense(force=false){
  const i=await licenseInfo(!!force);
  $("licStatus").textContent=i.status;
  $("licExpiry").textContent=i.expires;
  $("licDays").textContent=i.days==null?"-":`${i.days} hari`;
  $("licenseBadge").textContent=i.status;
  $("licenseBadge").className="badge "+(i.active?"ok":"off");
  $("start").disabled=!i.active;
  

  // Header: always show the current license state and remaining active period.
  const header=$("licenseHeader");
  const headerStatus=$("headerLicenseStatus");
  const headerDays=$("headerLicenseDays");
  headerLicenseExpiryAt=i.expiresAt || null;
  const headerExpiry=$("headerLicenseExpiry");
  if(header){
    header.classList.remove("expiring","expired");
    headerStatus.textContent=i.status;
    if(i.active){
      const days=Number(i.days);
      headerDays.textContent=Number.isFinite(days) ? `${days} hari` : "—";
      headerExpiry.textContent=i.expires && i.expires!=="-" ? `s.d. ${i.expires}` : "—";
      if(Number.isFinite(days) && days <= 7) header.classList.add("expiring");
    }else{
      headerDays.textContent=i.status==="EXPIRED" ? "0 hari" : "—";
      headerExpiry.textContent=i.expires && i.expires!=="-" ? `s.d. ${i.expires}` : "—";
      if(i.status==="EXPIRED") header.classList.add("expired");
    }
  }
  updateHeaderCountdown();

  lastLicenseActive=!!i.active;
  if(i.active){
    unlockScrapeMenu();
    applyFeatureLocks();
    // Preserve the currently selected workspace when license validation is
    // triggered by an action inside the activity monitor.
    if($("activityView").hidden) showMenu("scrape");
  }else{
    lockScrapeMenu();
    applyFeatureLocks();
  }
  return i.active;
}
async function activate(){
  hideActivationAlert();
  const key=$("licenseKey").value.trim().toUpperCase();
  if(!key){
    showActivationAlert("License Key kosong","Masukkan License Key terlebih dahulu.");
    return;
  }
  if(key.length<8){
    showActivationAlert("License Key tidak valid","Format License Key terlalu pendek. Periksa kembali key Anda.");
    return;
  }

  const btn=$("activate");
  btn.disabled=true;
  btn.classList.add("loading");
  btn.innerHTML="<span>⏳</span> MEMVERIFIKASI...";
  $("licenseMsg").textContent="Menghubungi License Server...";

  try{
    const r=await fetch(LICENSE_SERVER_URL+"/activate",{
      method:"POST",
      headers:{"content-type":"application/json"},
      body:JSON.stringify({
        license_key:key,
        hardware_id:hardwareId,
        app_version:chrome.runtime.getManifest().version
      })
    });

    let d={};
    try{d=await r.json()}catch(_){d={error:"Respons server tidak valid"}}

    if(!r.ok){
      const serverError=d.error||d.message||`Aktivasi gagal (HTTP ${r.status}).`;
      const [title,text]=explainActivationError(serverError);
      $("licenseMsg").textContent="";
      showActivationAlert(title,text,"error");
      await refreshLicense();
      return;
    }

    await chrome.storage.local.set({
      license:{
        license_key:key,
        expires_at:d.expires_at,
        activated_at:new Date().toISOString()
      }
    });

    $("licenseMsg").textContent=`Lisensi aktif sampai ${formatExpiry(d.expires_at)}.`;
    showActivationAlert(
      "License berhasil diaktifkan",
      `Masa aktif sampai ${formatExpiry(d.expires_at)}. Menu SCRAPE sekarang terbuka.`,
      "success"
    );
    await refreshLicense(true);
  }catch(e){
    const [title,text]=explainActivationError(e?.message||e);
    $("licenseMsg").textContent="";
    showActivationAlert(title,text,"error");
    lockScrapeMenu();
  }finally{
    btn.disabled=false;
    btn.classList.remove("loading");
    btn.innerHTML="<span>🔐</span> AKTIFKAN LICENSE";
  }
}

async function clearLicense(){
  await chrome.storage.local.remove("license"); $("licenseKey").value="";
  $("licenseMsg").textContent="Data license lokal dihapus. Binding di server TIDAK dihapus; Owner harus Reset Binding jika ingin dipindahkan.";
  await refreshLicense();
}

async function activeTab(){
  const tabs=await chrome.tabs.query({active:true,currentWindow:true});
  return tabs[0];
}
async function pingTab(){
  const tab=await activeTab();
  if(!tab?.id) return false;
  if(!/^https:\/\/(?:[^/]+\.)?cco-(?:work-)?agent\.bantusaku\.id(?:[:/]|$)/i.test(tab.url||"")) return false;
  try{
    await chrome.tabs.sendMessage(tab.id,{type:"PING"});
    return true;
  }catch(_){return false}
}
const ENGINE_DEFAULTS = Object.freeze({
  // Balanced defaults: tetap cepat, tetapi membatasi burst request ke server CCO.
  concurrency: 2,
  requestConcurrency: 2,
  requestInterval: 750,
  phoneConcurrency: 1,
});

function parseDpdInput(raw){
  // Accept pasted values like "31, 32", then normalize the field to "31,32".
  const compact=String(raw??"").replace(/\s+/g,"");
  if(!compact) return [];
  const parts=compact.split(",");
  if(parts.some(part=>!/^\d+$/.test(part))) throw new Error("Format DPD tidak valid. Gunakan angka dipisahkan koma, contoh 31,32.");
  const values=[...new Set(parts.map(Number))];
  if(values.some(n=>!Number.isSafeInteger(n)||n<0)) throw new Error("Nilai DPD tidak valid.");
  return values.sort((a,b)=>a-b);
}

const dpdInput=$("dpdFilter");
if(dpdInput){
  dpdInput.addEventListener("input",()=>{
    const pos=dpdInput.selectionStart;
    const before=dpdInput.value;
    const after=before.replace(/\s+/g,"").replace(/[^\d,]/g,"");
    if(before!==after){dpdInput.value=after;try{dpdInput.setSelectionRange(Math.max(0,pos-(before.length-after.length)),Math.max(0,pos-(before.length-after.length)));}catch(_){}}
  });
  dpdInput.addEventListener("blur",()=>{dpdInput.value=dpdInput.value.replace(/\s+/g,"");});
}

function scrapeOptions(){
  const num=(id,fallback)=>{const n=Number($(id)?.value);return Number.isFinite(n)?n:fallback};
  return {
    tenantId:154, pageSize:num("pageSize",100), maxPages:num("maxSize",0), retry:1,
    concurrency:ENGINE_DEFAULTS.concurrency,
    requestConcurrency:ENGINE_DEFAULTS.requestConcurrency,
    requestInterval:ENGINE_DEFAULTS.requestInterval,
    phoneConcurrency:ENGINE_DEFAULTS.phoneConcurrency,
    includePaymentRecap:false
  };
}

async function startScrape(){
  let selectedDpd;
  try{selectedDpd=parseDpdInput($("dpdFilter")?.value);if($("dpdFilter"))$("dpdFilter").value=selectedDpd.join(",");}
  catch(e){$("status").textContent=e.message;$("dpdFilter")?.focus();return;}
  if(!(await refreshLicense(true))) return;
  if(featureIsLocked("scrape")){ $("status").textContent=featureLockReason("scrape"); return; }
  const state=await inspectSession();
  if(!state.site){
    showApiModal("Tab belum siap","Buka dan login ke cco-work-agent.bantusaku.id pada salah satu tab Chrome sebelum menjalankan scraper.","Setelah halaman terbuka dan login, klik Coba Lagi."); return;
  }
  if(!state.content || !state.api){ await checkApiConnection(true); return; }
  try{
    const tab=state.tab;
    await chrome.tabs.sendMessage(tab.id,{type:"FEATURE_LOCKS_UPDATE",featureLocks,known:featureLockKnown});
    await chrome.tabs.sendMessage(tab.id,{type:"START_SCRAPE",options:{
      tenantId:154,pageSize:$("pageSize").value,maxPages:$("maxSize").value,
      dpdFilters:parseDpdInput($("dpdFilter")?.value),retry:1,includePaymentRecap:false
    }});
    runUiActive=true;$("start").disabled=true;$("stop").disabled=false;$("bar").style.width="0%";
    $("status").textContent="Scrape dimulai...";
  }catch(e){
    $("status").textContent="Session/tab belum siap. Refresh halaman lalu coba lagi.";
    showApiModal("Session/API belum siap","Extension belum menemukan session/API pada tab CCO yang tersimpan. Pastikan salah satu tab CCO tetap terbuka, lalu klik Coba Lagi.","Klik REFRESH HALAMAN dan tunggu sampai halaman selesai dimuat.");
  }
}

async function stopScrape(){
  const tab=await findSessionTab();
  if(tab?.id) try{await chrome.tabs.sendMessage(tab.id,{type:"STOP_SCRAPE"})}catch(_){ }
  $("stop").disabled=true;$("status").textContent="Meminta penghentian...";
}

let activityItems=[];
let activityBusy=false;
let activityLoadingTimer=null;
let activityLoadingPercent=0;
function parseActivityDate(value){
  if(value===null||value===undefined||value==="") return null;
  // select-derive-user-info returns lastAppOpenTime as a 13-digit Unix timestamp (ms).
  if(typeof value==="number" || /^\d{10,13}$/.test(String(value).trim())){
    let n=Number(value); if(n>0&&n<1e12)n*=1000;
    const d=new Date(n); return Number.isNaN(d.getTime())?null:d;
  }
  const raw=String(value).trim();
  // CCO also uses local Indonesian time: YYYY-MM-DD HH:mm:ss.
  const hasZone=/([zZ]|[+-]\d{2}:?\d{2})$/.test(raw);
  const m=!hasZone&&raw.match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?/);
  const date=m ? new Date(Number(m[1]),Number(m[2])-1,Number(m[3]),Number(m[4]),Number(m[5]),Number(m[6]||0)) : new Date(raw);
  return Number.isNaN(date.getTime()) ? null : date;
}
function formatActivityDate(value){
  const d=parseActivityDate(value);
  return d ? new Intl.DateTimeFormat("id-ID",{dateStyle:"medium",timeStyle:"medium"}).format(d) : (value||"Tidak tersedia");
}
function renderActivity(){
  const q=String($("activitySearch")?.value||"").trim().toLowerCase();
  const period=$("activityPeriod")?.value||"all";
  const now=new Date();
  const todayCount=activityItems.filter(x=>{const d=parseActivityDate(x.lastOpen);return d&&d.toDateString()===now.toDateString()}).length;
  const unknownCount=activityItems.filter(x=>!parseActivityDate(x.lastOpen)).length;
  $("activityTotal").textContent=activityItems.length.toLocaleString("id-ID");
  $("activityToday").textContent=todayCount.toLocaleString("id-ID");
  $("activityUnknown").textContent=unknownCount.toLocaleString("id-ID");
  let rows=activityItems.filter(x=>[x.name,x.phone,x.caseId,x.caseCode].join(" ").toLowerCase().includes(q));
  if(period==="unknown") rows=rows.filter(x=>!parseActivityDate(x.lastOpen));
  else if(period!=="all"){
    const days=period==="today"?1:Number(period);
    const start=new Date(now);start.setHours(0,0,0,0);start.setDate(start.getDate()-(days-1));
    rows=rows.filter(x=>{const d=parseActivityDate(x.lastOpen);return d&&d>=start&&d<=now});
  }
  rows.sort((a,b)=>(parseActivityDate(b.lastOpen)?.getTime()||0)-(parseActivityDate(a.lastOpen)?.getTime()||0));
  const body=$("activityRows");
  if(!rows.length){body.innerHTML='<tr><td colspan="5" class="activity-empty">Tidak ada pengguna yang cocok dengan filter.</td></tr>';return;}
  body.innerHTML=rows.slice(0,1000).map((x,i)=>{
    const date=parseActivityDate(x.lastOpen),fresh=date&&(Date.now()-date.getTime()<=24*60*60*1000);
    return `<tr><td class="activity-rank">${i+1}</td><td><strong>${escapeHtml(x.name||"Nama tidak tersedia")}</strong><small>${escapeHtml(x.phone||"Nomor tidak tersedia")}</small></td><td><strong>${escapeHtml(x.caseId||"-")}</strong><small>${escapeHtml(x.caseCode||"")}</small></td><td class="activity-date">${escapeHtml(formatActivityDate(x.lastOpen))}</td><td><span class="activity-pill ${fresh?"fresh":date?"seen":"unknown"}">${fresh?"BARU":date?"TERCATAT":"TIDAK ADA DATA"}</span></td></tr>`;
  }).join("");
}
function updateActivityLoadingProgress(value, text){
  activityLoadingPercent=Math.max(0,Math.min(100,Math.round(value)));
  const pct=$("activityLoadingPercent"), bar=$("activityLoadingBar"), msg=$("activityLoadingText");
  if(pct) pct.textContent=activityLoadingPercent+"%";
  if(bar) bar.style.width=activityLoadingPercent+"%";
  if(msg && text) msg.textContent=text;
}
function setActivityLoading(loading){
  const el=$("activityLoading");
  if(el) el.hidden=!loading;
  if(loading){
    if(activityLoadingTimer) clearInterval(activityLoadingTimer);
    updateActivityLoadingProgress(0,"Menghubungkan ke CCO dan menyiapkan data...");
    const stages=[{at:12,text:"Menghubungkan ke CCO..."},{at:28,text:"Memeriksa data aktivitas..."},{at:48,text:"Mengambil daftar aktivitas..."},{at:68,text:"Memproses data pengguna..."},{at:82,text:"Menyusun data terbaru..."},{at:92,text:"Hampir selesai..."}];
    let stageIndex=0;
    activityLoadingTimer=setInterval(()=>{
      if(activityLoadingPercent<92){
        const next=Math.min(92,activityLoadingPercent+(activityLoadingPercent<40?4:activityLoadingPercent<75?3:1));
        while(stageIndex<stages.length-1 && next>=stages[stageIndex+1].at) stageIndex++;
        updateActivityLoadingProgress(next,stages[stageIndex].text);
      }
    },260);
  }else{
    if(activityLoadingTimer){clearInterval(activityLoadingTimer);activityLoadingTimer=null;}
    updateActivityLoadingProgress(100,"Data aktivitas berhasil dimuat.");
    setTimeout(()=>{const current=$("activityLoading");if(current) current.hidden=true;},180);
  }
}

async function refreshActivity(){
  if(activityBusy)return;
  if(!(await refreshLicense(true)))return;
  if(featureIsLocked("activity")){$("activityStatus").textContent=featureLockReason("activity");return;}
  const state=await inspectSession();
  if(!state.site||!state.content||!state.api){
    $("activityStatus").textContent="Buka dan login ke cco-work-agent.bantusaku.id, lalu coba refresh kembali.";
    if(!state.site) showApiModal("Tab CCO belum siap","Buka dan login ke cco-work-agent.bantusaku.id sebelum mengambil data aktivitas pengguna.");
    else await checkApiConnection(true);
    return;
  }
  activityBusy=true;$("activityRefresh").disabled=true;$("activityRefresh").textContent="Memuat...";
  $("activityStatus").textContent="Mengambil data terbaru dari CCO...";
  setActivityLoading(true);
  try{
    await chrome.tabs.sendMessage(state.tab.id,{type:"FEATURE_LOCKS_UPDATE",featureLocks,known:featureLockKnown});
    await chrome.tabs.sendMessage(state.tab.id,{type:"GET_LAST_APP_OPEN_ACTIVITY"});
  }catch(e){$("activityStatus").textContent="Gagal meminta data: "+String(e?.message||e);activityBusy=false;$("activityRefresh").disabled=featureIsLocked("activity");$("activityRefresh").textContent="↻ Refresh";setActivityLoading(false);}
}

chrome.runtime.onMessage.addListener(msg=>{
  if(msg.type==="ACTIVITY_DATA"){
    activityItems=Array.isArray(msg.items)?msg.items:[];
    renderActivity();
    $("activityUpdated").textContent="Diperbarui "+new Intl.DateTimeFormat("id-ID",{dateStyle:"medium",timeStyle:"short"}).format(new Date());
    activityBusy=false;$("activityRefresh").disabled=featureIsLocked("activity");$("activityRefresh").textContent="↻ Refresh";setActivityLoading(false);
  }
  if(msg.type==="ACTIVITY_STATUS"){
    $("activityStatus").textContent=msg.message||"";
    if(msg.status==="error") {activityBusy=false;$("activityRefresh").disabled=featureIsLocked("activity");$("activityRefresh").textContent="↻ Refresh";setActivityLoading(false);}
    if(msg.status==="done") {activityBusy=false;$("activityRefresh").disabled=featureIsLocked("activity");$("activityRefresh").textContent="↻ Refresh";setActivityLoading(false);}
  }
  if(msg.type==="SCRAPER_STATUS"){
    if(msg.message) $("status").textContent=msg.message;
  }
  if(msg.type==="SCRAPER_PROGRESS"){
    if(msg.phase==="CASE" || msg.phase==="PAYMENT_CASE") $("status").textContent=`Case page ${msg.page}: ${msg.total} case terkumpul`;
    else if(msg.phase==="PAYMENT") {
      const pct=msg.total?Math.round(msg.index/msg.total*100):0;
      $("bar").style.width=pct+"%";
      $("status").textContent=`Rekap pembayaran ${msg.index}/${msg.total}`;
      $("caseCount").textContent=msg.index||0;
    } else {
      const pct=msg.total?Math.round(msg.index/msg.total*100):0;
      $("bar").style.width=pct+"%";
      $("status").textContent=`Case ${msg.index}/${msg.total} • ${msg.users||0} user • ${msg.contacts||0} contact`;
      $("caseCount").textContent=msg.index||0;$("userCount").textContent=msg.users||0;$("contactCount").textContent=msg.contacts||0;
    }
  }
  if(msg.type==="SCRAPER_DONE"){
    runUiActive=false;$("stop").disabled=true;applyFeatureLocks();$("bar").style.width="100%";
    $("caseCount").textContent=msg.cases;$("userCount").textContent=msg.users;$("contactCount").textContent=msg.contacts;
    $("status").textContent=featureIsLocked("scrape")?featureLockReason("scrape"):`Selesai. File hasil masuk ke folder download "${msg.folder}".`;
  }
  if(msg.type==="SCRAPER_ERROR"){
    runUiActive=false;$("stop").disabled=true;applyFeatureLocks();refreshLicense(true); $("status").textContent="ERROR: "+msg.message;
  }
});

$("menuLicense").onclick=()=>showMenu("license");
$("menuScrape").onclick=async()=>{
  if(await refreshLicense(true) && !featureIsLocked("scrape")) showMenu("scrape");
};
$("menuActivity").onclick=async()=>{
  if(await refreshLicense(true) && !featureIsLocked("activity")){
    showMenu("activity");
    if(!activityItems.length) refreshActivity();
  }
};
$("activityRefresh").onclick=refreshActivity;
$("activitySearch").addEventListener("input",renderActivity);
$("activityPeriod").addEventListener("change",renderActivity);

(async()=>{
  try{ hardwareId=await getHardwareId(); $("deviceId").textContent=hardwareId; }
  catch(e){ $("deviceId").textContent="DEVICE ID GAGAL DIBUAT"; $("licenseMsg").textContent=e.message; }
  showMenu("license");
  const saved=await getLicense(); $("licenseKey").value=saved.license_key||"";
  if(hardwareId) {
    const active = await refreshLicense(true);
    if(active) startMessagePolling();
  }
  if(!$("scrapeView").hidden){
    await checkApiConnection(false);
  }
})();
$("activate").onclick=activate; $("clearLicense").onclick=clearLicense; $("start").onclick=startScrape; $("stop").onclick=stopScrape;
$("activationAlertClose")?.addEventListener("click",hideActivationAlert);
$("apiModalClose")?.addEventListener("click",hideApiModal);
$("apiModalRetry")?.addEventListener("click",async()=>{ hideApiModal(); await checkApiConnection(true); });
$("apiModalRefresh")?.addEventListener("click",refreshActivePage);
$("apiModal")?.addEventListener("click",e=>{ if(e.target.classList.contains("api-modal-backdrop")) hideApiModal(); });
chrome.tabs?.onUpdated?.addListener((tabId,changeInfo)=>{
  if(changeInfo.status==="complete" && !$("scrapeView").hidden) setTimeout(()=>checkApiConnection(false),700);
});
setInterval(()=>{ if(!$("scrapeView")?.hidden) checkApiConnection(false); }, 30000);

// Refresh server-controlled feature locks regularly, including while the
// user is viewing the Activity workspace or another Chrome window.
setInterval(async()=>{
  if(!hardwareId)return;
  const lic=await getLicense();
  if(!lic?.license_key)return;
  await refreshLicense(true);
},20000);

// Owner lock explanations, including disabled buttons.
(() => {
  const targets = {menuScrape:"scrape",start:"scrape",menuActivity:"activity",activityRefresh:"activity"};
  const tip=document.createElement("div");
  tip.className="owner-lock-tooltip";
  tip.setAttribute("role","tooltip");
  tip.hidden=true;
  document.body.appendChild(tip);
  document.addEventListener("mousemove", e=>{
    let reason="";
    for(const [id,feature] of Object.entries(targets)){
      const el=document.getElementById(id);
      if(!el || !featureIsLocked(feature)) continue;
      const r=el.getBoundingClientRect();
      if(r.width && r.height && e.clientX>=r.left && e.clientX<=r.right && e.clientY>=r.top && e.clientY<=r.bottom){
        reason=featureLockReason(feature); break;
      }
    }
    if(!reason){tip.hidden=true;return;}
    tip.textContent=reason;tip.hidden=false;
    tip.style.left=Math.max(8,Math.min(e.clientX+12,window.innerWidth-tip.offsetWidth-8))+"px";
    tip.style.top=Math.max(8,Math.min(e.clientY+16,window.innerHeight-tip.offsetHeight-8))+"px";
  });
  document.addEventListener("mouseleave",()=>{tip.hidden=true;});
  window.addEventListener("blur",()=>{tip.hidden=true;});
})();
