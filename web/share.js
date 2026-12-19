import initOob,{closeShareCapsule,openSealedShareCapsule,s3nomi_oob_get_rust_content_hash,scrubOobWebrtcCaches,streamSharedObject,validateShareSdpAndIce} from '/pkg-oob/s3nomi_oob_wasm.js';
const LANGS=['en','es','ar','zh','ru','hi'],RTL=new Set(['ar']),SHARE_RE=/^sh_[A-Za-z0-9_-]{1,125}$/,FRAG_RE=/^[A-Za-z0-9_-]{43}$/,MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES = 8192,CTL_RE=/[\u0000-\u001f\u007f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g,BAD_CAP=/\[s3nomi:(aeadDecryptionFailed|shareCapsuleInvalid|nonV3BespokeCiphertext|outOfBandCoordinateInvalid)\]/,P='[s3nomi:',Q=new URLSearchParams(location.search);
const $=(i)=>document.getElementById(i),txt=(i,v)=>($(i).textContent=v),hid=(i,v)=>($(i).hidden=v),on=(i,e,f)=>$(i).addEventListener(e,f),scrub=(a)=>{for(const p of a)p?.fill(0);a.length=0;},drop=(r)=>r.body?.cancel().catch(()=>{});
const L={
en:'S3nomi Share|Lang|File|Size|Mode|Expires|Raw Ciphertext|No subkey; decrypt via S3nomi.|Cancel|Open in S3nomi App|Copy Link|P2P OpSec & Tor/VPN|Hides content, not IP; use VPN/Tor or S3nomi App.|Verifying…|Verified|Autonomi WebRTC P2P (0 B).|Decrypted (S3N\\x03)|None|Download P2P|Streaming…|✓|Saved; keys scrubbed.|Cancelled.|Unavailable For Legal Reasons|Disabled legally|Expired|Expired/revoked.|UDP Blocked|No HTTP; open S3nomi App via VPN/Tor.|Invalid Link|Bad #capsule_key.|Invalid share identifier (share_id).|Attestation failed.|Error|B',
es:'S3nomi|Idioma|Archivo|Tamaño|Modo|Expira|Cifrado Crudo|Sin subclave; usa S3nomi.|Cancelar|Abrir en S3nomi|Copiar|OpSec P2P y Tor/VPN|Archivo privado, IP no; VPN/Tor o S3nomi.|Verificando…|Verificada|WebRTC P2P (0 B).|Descifrado (S3N\\x03)|Nunca|Descargar|Cargando…|✓|Guardado.|Cancelado.|No Disponible Legal|Bloqueo legal|Expirado|Expirado.|UDP Bloqueado|Sin HTTP; S3nomi por VPN/Tor.|Inválido|Error #capsule_key.|share_id inválido.|Fallo verificación.|Error|B',
ar:'S3nomi|اللغة|الملف|الحجم|الوضع|الانتهاء|مشفر خام|فك بـ S3nomi.|إلغاء|S3nomi|نسخ|P2P و Tor/VPN|الملف محمي لا IP؛ VPN/Tor/S3nomi.|تحقق…|موثق|WebRTC P2P (0 B).|مفكوك (S3N\\x03)|لا|تنزيل|بث…|✓|حُفظ.|أُلغي.|محجوب قانونياً|معطل قانونياً|منتهي|منتهي.|UDP محجوب|بلا HTTP؛ S3nomi بـ VPN/Tor.|غير صالح|خطأ #capsule_key.|share_id غير صالح.|فشل التحقق|خطأ|B',
zh:'S3nomi|语言|文件|大小|模式|过期|原始密文|无密钥，用 S3nomi 解密。|取消|S3nomi|复制|P2P 与 Tor/VPN|隐藏文件不藏 IP；VPN/Tor 或 S3nomi。|验证中…|已验证|WebRTC P2P (0 B)。|解密 (S3N\\x03)|无|下载|校验…|✓|已保存。|已取消。|法律不可用|法律禁用|过期|过期/撤销。|UDP 受阻|无 HTTP；S3nomi 走 VPN/Tor。|无效|#capsule_key 无效。|share_id 无效。|验证失败。|错误|B',
ru:'S3nomi|Язык|Файл|Размер|Режим|Срок|Шифротекст|Для S3nomi.|Отмена|S3nomi|Копия|P2P и Tor/VPN|Скрыт файл, не IP; VPN/Tor/S3nomi.|Проверка…|Проверено|WebRTC P2P (0 Б).|Расшифр. (S3N\\x03)|Нет|Скачать|Поток…|✓|Сохранено.|Отменено.|Юр. отказ|Запрет закона|Истекла|Отозвана.|UDP блок|Нет HTTP; S3nomi с VPN/Tor.|Ошибка|#capsule_key неверен.|Неверный share_id.|Сбой проверки.|Ошибка|Б',
hi:'S3nomi|भाषा|फ़ाइल|आकार|मोड|सीमा|रॉ|S3nomi खोलें|रद्द|S3nomi|कॉपी|P2P व Tor/VPN|गुप्त फ़ाइल, IP नहीं; VPN/Tor/S3nomi।|जाँच…|सत्यापित|WebRTC P2P (0 B)।|डिक्रिप्ट (S3N\\x03)|नहीं|डाउनलोड|WASM…|✓|सहेजा।|रद्द।|कानूनी बंद|कानूनी रोक|समाप्त|समाप्त।|UDP बंद|HTTP नहीं; VPN/Tor पर S3nomi।|अमान्य|#capsule_key ग़लत।|share_id अमान्य।|असत्यापित|त्रुटि|B',
};
const detectLang=()=>[Q.get('lang'),...(navigator.languages||[]),navigator.language].map((x)=>String(x||'').trim().toLowerCase().split('-')[0]).find((x)=>LANGS.includes(x))||'en';
const fmt=(n,u)=>{n=+n||0;let i=0,v=n;for(;v>=1024&&i<4;i++)v/=1024;return i?`${v.toFixed(1)} ${' KMGT'[i]}iB (${n})`:`${n} ${u}`;};
async function readBounded(r0,mx=MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES){
const fl=()=>{throw new Error(`${P}shareCapsuleInvalid] >8192B`);},cl=r0.headers.get('content-length');
if(cl!==null&&(!/^\d+$/.test(cl.trim())||+cl.trim()>mx)){await drop(r0);fl();}
if(!r0.body?.getReader){const b=new Uint8Array(await r0.arrayBuffer());if(b.byteLength>mx){b.fill(0);fl();}return b;}
const r=r0.body.getReader(),bf=new Uint8Array(mx);let n=0;
try{for(;;){const{value:v,done:d}=await r.read();if(d)break;if(!v?.byteLength)continue;if(n+v.byteLength>mx){v.fill(0);await r.cancel().catch(()=>{});fl();}bf.set(v,n);n+=v.byteLength;v.fill(0);}const o=bf.slice(0,n);bf.fill(0);return o;}catch(e){bf.fill(0);throw e;}
}
let wr0=false,t=[];
function installSsrf(){
const p=window.RTCPeerConnection?.prototype,s0=Symbol.for('s3nomi.share.ssrf');
if(!p||p[s0])return;
for(const[k,pk]of[['setRemoteDescription',(d)=>typeof d?.sdp==='string'?d.sdp:''],['addIceCandidate',(c)=>typeof c?.candidate==='string'?c.candidate:typeof c==='string'?c:'']]){
const o=p[k];
p[k]=function(a,...r){
try{const s=pk(a);if(s){if(!wr0)throw new Error(`${P}invalidEndpoint] WebRTC blocked`);validateShareSdpAndIce(s);}}
catch(err){return Promise.reject(err);}
return o.call(this,a,...r);
};
}
Object.defineProperty(p,s0,{value:true});
}
function renderStrings(l){
t=(L[l]||L.en).split('|');document.documentElement.lang=l;document.documentElement.dir=RTL.has(l)?'rtl':'ltr';document.title=t[0];
for(let i=0;i<=8;i++)txt(`t${i}`,t[i]);
txt('deep-link-btn',txt('edl',t[9]));txt('t10',txt('ecp',t[10]));txt('opsec-title',t[11]);txt('opsec-body',t[12]);$('lang-select').value=l;
}
async function main(){
let lang=detectLang(),h=0,ab=null,streamBusy=false,meta,vw,tot=0,nm='';
renderStrings(lang);installSsrf();
const m=(location.pathname||'').match(/^\/s\/(sh_[A-Za-z0-9_-]+)\/?$/),id=m?m[1]:Q.get('id')||'',fg=(location.hash||'').replace(/^#/,'');
const dp=SHARE_RE.test(id)&&FRAG_RE.test(fg)?`s3nomi://share/${id}#${fg}`:null;
const clH=()=>{if(h){try{closeShareCapsule(h);}catch(_){}h=0;}};
const sh=(er,st,ti,bi,op='')=>{
if(er)clH();
vw=[er,st,ti,bi,op];$('share-main').dataset.shareState=st;
if(!er){$('sb').className=op?`c ${op}`:'c';hid('sb',0);txt('status-title',t[ti]);txt('status-body',bi!==null?t[bi]:'');return;}
hid('sb',hid('rp',1));hid('ep',0);
txt('error-title',st==='legal-takedown'?`HTTP 451 — ${t[ti]}`:t[ti]);
const b=bi!==null?t[bi]+(st==='legal-takedown'?' (ShareLinkDisabledLegal)':st==='udp-blocked'?' (OutOfBandUdpBlocked)':''):'';
txt('error-body',b&&op?`${b} (${op})`:b||op);
const q=st==='udp-blocked'||st==='error';hid('ea',!(q&&dp));if(q&&dp)$('edl').href=dp;
};
const onE=(e,rd)=>{
const s=String(e?.message||e);
if(s.includes(`${P}shareLinkExpiredOrRevoked]`))sh(1,'expired-or-revoked',25,26);
else if(s.includes(`${P}outOfBandUdpBlocked]`))sh(1,'udp-blocked',27,28);
else if(BAD_CAP.test(s))sh(1,'invalid',29,32,rd?s:'');
else sh(1,'error',33,null,s);
};
const rnM=()=>{
const rw=meta.mode==='rawCiphertext';
txt('meta-filename-val',nm);txt('msz',fmt(tot,t[34]));txt('meta-mode-val',rw?t[6]:t[16]);
txt('mex',typeof meta.expiresAtUnixMs==='number'?new Date(meta.expiresAtUnixMs).toLocaleString(lang):t[17]);
hid('raw-warning',!rw);hid('rel',!meta.expectedBlake3EtagHex);
if(rw&&meta.expectedBlake3EtagHex)txt('raw-etag-val',`BLAKE3 ETag: ${meta.expectedBlake3EtagHex}`);
if(dp)$('deep-link-btn').href=dp;
txt('db',ab?t[19]:t[18]);
};
on('lang-select','change',(e)=>{if(!LANGS.includes(e.target.value))return;lang=e.target.value;renderStrings(lang);sh(...vw);if(meta)rnM();});
const cp=async(b)=>{try{await navigator.clipboard.writeText(location.href);const p=b.textContent;b.textContent=t[20];setTimeout(()=>{b.textContent=p;},2e3);}catch(_){}};
on('t10','click',()=>cp($('t10')));on('ecp','click',()=>cp($('ecp')));
const by=()=>{ab?.abort();ab=null;clH();try{scrubOobWebrtcCaches();}catch(_){}};
for(const ev of['pagehide','beforeunload'])addEventListener(ev,by);
sh(0,'loading',13,null);
if(!SHARE_RE.test(id))return sh(1,'invalid',29,31);
if(!FRAG_RE.test(fg))return sh(1,'invalid',29,30);
let res;
try{res=await fetch(`/_s3nomi/shares/${encodeURIComponent(id)}`,{method:'GET',credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer'});}
catch(e){return sh(1,'error',33,null,String(e?.message||e));}
if(res.status === 451)return await drop(res),sh(1,'legal-takedown',23,24);
if(res.status===404||res.status===410)return await drop(res),sh(1,'expired-or-revoked',25,26);
if(!res.ok){
let c='';try{const eb=await readBounded(res);c=JSON.parse(new TextDecoder().decode(eb))?.code||'';eb.fill(0);}catch(_){}
return c==='ShareLinkDisabledLegal'?sh(1,'legal-takedown',23,24):sh(1,'error',33,null,`HTTP ${res.status}`);
}
let rwB=null;
try{
rwB=await readBounded(res);//capsule_b64
await initOob('/pkg-oob/s3nomi_oob_wasm_bg.wasm');s3nomi_oob_get_rust_content_hash();
wr0=true;meta=openSealedShareCapsule(rwB,id,fg,Date.now());h=meta.handle;
tot=meta.mode==='v3Subkey'&&typeof meta.plaintextSize==='number'?meta.plaintextSize:meta.fileLength;
nm=(meta.displayFilename||'').replace(CTL_RE,'').trim().slice(0,255)||(meta.mode==='rawCiphertext'?'shared-object.s3nomi-enc':'shared-object.bin');
}catch(e){return onE(e,0);}finally{rwB?.fill(0);}
hid('rp',0);hid('ep',1);rnM();sh(0,'ready',14,15,'o');
on('t8','click',()=>ab?.abort());
on('db','click',async()=>{
if(!h||!meta||ab||streamBusy)return;
streamBusy = true;$('db').disabled=1;
const ps=[];let w=null;
if(window.showSaveFilePicker){
try{w=await(await window.showSaveFilePicker({suggestedName:nm})).createWritable();}
catch(e){if(e?.name==='AbortError'){streamBusy=false;$('db').disabled=!h;return;}w=null;}
}
ab=new AbortController();hid('t8',0);hid('pw',0);$('dp').max=Math.max(1,tot);
const pg=(rx)=>{$('dp').value=Math.min($('dp').max,rx);txt('pt',`${fmt(rx,t[34])} / ${fmt(tot,t[34])}`);};
let rx=0;pg(0);rnM();sh(0,'downloading',19,null);
try{
await streamSharedObject(h,async(ch)=>{
const c=new Uint8Array(ch);ch.fill(0);rx+=c.byteLength;pg(rx);
if(w){try{await w.write(c);}finally{c.fill(0);}}else ps.push(c);
},ab.signal);
if(w){await w.close();w=null;}
else{
const u=URL.createObjectURL(new Blob(ps,{type:'application/octet-stream'})),a=document.createElement('a');
scrub(ps);a.href=u;a.download=nm;a.rel='noopener';
document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),1e4);
}
sh(0,'complete',21,null,'o');clH();
}catch(e){
if(w)await w.abort().catch(()=>{});
if(String(e?.message||e).includes(`${P}cancelled]`)||ab.signal.aborted)sh(0,'ready',14,22,'w');
else onE(e,1);
}finally{scrub(ps);streamBusy=false;ab=null;hid('t8',1);$('db').disabled=!h;if(meta)rnM();}
});
}
main();
