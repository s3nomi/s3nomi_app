import initOob,{closeShareCapsule,openSealedShareCapsule,probeShareWebrtcReachability,s3nomi_oob_get_rust_content_hash,scrubOobWebrtcCaches,streamSharedObject,validateShareSdpAndIce} from '/pkg-oob/s3nomi_oob_wasm.js';
const LG=['en','es','ar','zh','ru','hi'],RTL=new Set(['ar']),SR=/^sh_[A-Za-z0-9_-]{1,125}$/,FR=/^[A-Za-z0-9_-]{43}$/,MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES = 8192,CR=/[\u0000-\u001f\u007f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g,BC=/\[s3nomi:(aeadDecryptionFailed|shareCapsuleInvalid|nonV3BespokeCiphertext|outOfBandCoordinateInvalid)\]/,P='[s3nomi:',Q=new URLSearchParams(location.search),MB=/Android|iPhone|iPad|iPod|Mobile/i.test(navigator.userAgent||'')||navigator.maxTouchPoints>1&&/Mac/.test(navigator.platform||'')||(navigator.deviceMemory&&navigator.deviceMemory<=4),BCAP=(MB?200:512)*1048576;
const D=document,DE=D.documentElement,$=i=>D.getElementById(i),tx=(i,v)=>($(i).textContent=v),hd=(i,v)=>($(i).hidden=v),on=(i,e,f)=>$(i).addEventListener(e,f),sc=a=>{for(const p of a)p?.fill(0);a.length=0;},dr=r=>r.body?.cancel().catch(()=>{}),fO=m=>({method:m,credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer'}),DB='deep-link-btn',SN='shared-object.bin';
const L={
en:'s3nomi Share|Lang|File|Size|Mode|Expires|Raw Ciphertext|Decrypt via s3nomi.|Cancel|Open in s3nomi App|Copy Link|P2P OpSec & Tor/VPN|Content private, IP not; use VPN/Tor.|Verifying…|Ready|WebRTC P2P (0 B).|Decrypted (S3N\\x03)|None|Download P2P|Streaming…|✓|Saved; keys scrubbed.|Cancelled.|Unavailable For Legal Reasons|Legal block|Expired|Expired/revoked.|UDP Blocked|No HTTP; open s3nomi App.|Invalid Link|Bad #capsule_key.|Bad share_id.|Attestation failed.|Error|B|RAM 200/512 MiB; App if big.|1 open!|WebRTC OK; click again (1 open):|Report abuse, malware, or CSAM: email | with the full share URL (including the | decryption key) and details so we can verify the offense, revoke the share, and terminate the offending account. DMCA notices: |Terms of Service|Ready; click to save (0 extra opens).',
es:'s3nomi|Idioma|Archivo|Tamaño|Modo|Expira|Cifrado Crudo|Usa s3nomi.|Cancelar|Abrir en s3nomi|Copiar|OpSec P2P|IP visible; VPN/Tor.|Verificando…|Listo|WebRTC P2P.|Descifrado (S3N\\x03)|Nunca|Descargar|Cargando…|✓|Guardado.|Cancelado.|Legal|Bloqueo legal|Expirado|Expirado.|UDP Bloqueado|Sin HTTP; usa s3nomi.|Inválido|Bad #capsule_key.|share_id inválido.|Fallo firma.|Error|B|RAM 200/512 MiB; App si grande.|¡1 uso!|WebRTC OK; clic otra vez (1 uso):|Reportar abuso, malware o CSAM: escribe a | con la URL completa (incluyendo la clave | de descifrado) y detalles para verificar y revocar. DMCA: |Términos|Listo; clic para guardar (0 usos extra).',
ar:'s3nomi|اللغة|الملف|الحجم|الوضع|الانتهاء|خام|بـ s3nomi.|إلغاء|s3nomi|نسخ|P2P/VPN|IP ظاهر؛ VPN/Tor.|تحقق…|جاهز|WebRTC P2P.|مفكوك (S3N\\x03)|لا|تنزيل|بث…|✓|حُفظ.|أُلغي.|قانوني|محجوب قانونياً|منتهي|منتهي.|UDP محجوب|بلا HTTP؛ s3nomi.|غير صالح|خطأ مفتاح.|share_id خطأ.|فشل تحقق|خطأ|B|RAM 200/512 MiB؛ App للكبير.|مرة!|WebRTC جاهز؛ انقر لمرة:|للإبلاغ عن إساءة أو CSAM: راسل | مع الرابط الكامل (شاملاً مفتاح | فك التشفير) والتفاصيل للتحقق والإلغاء. DMCA: |الشروط|جاهز؛ انقر للحفظ (0 فتح إضافي).',
zh:'s3nomi|语言|文件|大小|模式|过期|密文|用 s3nomi 解密。|取消|s3nomi|复制|P2P/VPN|不藏 IP；用 VPN/Tor。|验证…|就绪|WebRTC P2P。|解密 (S3N\\x03)|无|下载|校验…|✓|已保存。|已取消。|法律禁用|法律禁用|过期|过期/撤销。|UDP 受阻|无 HTTP；用 s3nomi。|无效|#capsule_key 无效。|share_id 无效。|验证失败。|错误|B|内存200/512MiB；用App。|仅1次!|WebRTC就绪；再点耗1次:|举报滥用、恶意软件或 CSAM：发邮件至 |，附上完整分享链接（含 | 解密密钥）及详情以便核实并撤销。DMCA：|服务条款|就绪；点击保存（不耗次数）。',
ru:'s3nomi|Язык|Файл|Размер|Режим|Срок|Шифр|Для s3nomi.|Отмена|s3nomi|Копия|P2P/VPN|IP виден; VPN/Tor.|Проверка…|Готово|WebRTC P2P.|Расшифр. (S3N\\x03)|Нет|Скачать|Поток…|✓|Сохранено.|Отменено.|Юр. отказ|Запрет|Истекла|Отозвана.|UDP блок|Нет HTTP; s3nomi.|Ошибка|Неверный ключ.|Неверный id.|Сбой проверки.|Ошибка|Б|ОЗУ 200/512 MiB; App.|1 откр.!|WebRTC OK; ещё раз (1 откр.):|Жалобы, вредонос или CSAM: пишите на | с полной ссылкой (включая ключ | расшифровки) и деталями для проверки и отзыва. DMCA: |Условия|Готово; нажмите сохранить (0 доп. откр.).',
hi:'s3nomi|भाषा|फ़ाइल|आकार|मोड|सीमा|रॉ|s3nomi खोलें|रद्द|s3nomi|कॉपी|P2P/VPN|IP नहीं छिपता; VPN/Tor।|जाँच…|तैयार|WebRTC P2P।|डिक्रिप्ट (S3N\\x03)|नहीं|डाउनलोड|बहाव…|✓|सहेजा।|रद्द।|कानूनी बंद|कानूनी रोक|समाप्त|समाप्त।|UDP बंद|HTTP नहीं; s3nomi।|अमान्य|ग़लत कुंजी।|id अमान्य।|असत्यापित|त्रुटि|B|RAM 200/512 MiB; App।|1 बार!|WebRTC OK; फिर दबाएँ:|दुरुपयोग, मैलवेयर या CSAM की रिपोर्ट: | पर पूरा लिंक (| डिक्रिप्शन कुंजी सहित) और विवरण भेजें ताकि जाँच कर रद्द किया जा सके। DMCA: |शर्तें|तैयार; सहेजने के लिए दबाएँ (0 अतिरिक्त)।',
};
const dL=()=>[Q.get('lang'),...(navigator.languages||[]),navigator.language].map(x=>String(x||'').trim().toLowerCase().split('-')[0]).find(x=>LG.includes(x))||'en';
const fmt=(n,u)=>{n=+n||0;let i=0,v=n;for(;v>=1024&&i<4;i++)v/=1024;return i?`${v.toFixed(1)} ${' KMGT'[i]}iB (${n})`:`${n} ${u}`;};
async function rdB(r0,mx=MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES){
const fl=()=>{throw new Error(`${P}shareCapsuleInvalid] >8192B`);},cl=r0.headers.get('content-length');
if(cl!==null&&(!/^\d+$/.test(cl.trim())||+cl.trim()>mx)){await dr(r0);fl();}
if(!r0.body?.getReader){const b=new Uint8Array(await r0.arrayBuffer());if(b.byteLength>mx){b.fill(0);fl();}return b;}
const r=r0.body.getReader(),bf=new Uint8Array(mx);let n=0;
try{for(;;){const{value:v,done:d}=await r.read();if(d)break;if(!v?.byteLength)continue;if(n+v.byteLength>mx){v.fill(0);await r.cancel().catch(()=>{});fl();}bf.set(v,n);n+=v.byteLength;v.fill(0);}const o=bf.slice(0,n);bf.fill(0);return o;}catch(e){bf.fill(0);throw e;}
}
let wr0=0,t=[];
function iS(){
const p=window.RTCPeerConnection?.prototype,s0=Symbol.for('s3nomi.share.ssrf');
if(!p||p[s0])return;
for(const[k,pk]of[['setRemoteDescription',d=>typeof d?.sdp==='string'?d.sdp:''],['addIceCandidate',c=>typeof c?.candidate==='string'?c.candidate:typeof c==='string'?c:'']]){
const o=p[k];p[k]=function(a,...r){try{const s=pk(a);if(s){if(!wr0)throw new Error(`${P}invalidEndpoint] WebRTC blocked`);validateShareSdpAndIce(s);}}catch(err){return Promise.reject(err);}return o.call(this,a,...r);};
}
Object.defineProperty(p,s0,{value:1});
}
function rS(l){
t=(L[l]||L.en).split('|');DE.lang=l;DE.dir=RTL.has(l)?'rtl':'ltr';D.title=t[0];
for(let i=0;i<=8;i++)tx(`t${i}`,t[i]);
tx(DB,tx('edl',t[9]));tx('t10',tx('ecp',t[10]));tx('opsec-title',t[11]);tx('opsec-body',t[12]);for(let i=0;i<3;i++)tx(`f${i}`,t[38+i]);tx('ft',t[41]);$('ft').href=l==='en'?'https://s3nomi.net/terms':`https://s3nomi.net/${l}/terms`;$('lang-select').value=l;
}
async function main(){
let lang=dL(),h=0,bu=null,ab,streamBusy=0,mt,vw,tot=0,nm=SN,exM,rm,ok1=0;
rS(lang);iS();
const m=(location.pathname||'').match(/^\/s\/(sh_[A-Za-z0-9_-]+)\/?$/),id=m?m[1]:Q.get('id')||'',fg=(location.hash||'').replace(/^#/,''),dp=SR.test(id)&&FR.test(fg)?`s3nomi://share/${id}#${fg}`:null,su=`/_s3nomi/shares/${encodeURIComponent(id)}`;
const cH=()=>{if(h){try{closeShareCapsule(h);}catch(_){}h=0;}};
const rB=()=>{if(bu){URL.revokeObjectURL(bu);bu=null;}$('sa')?.remove();};
const sh=(er,st,ti,bi,op='',kc=0,b2=null)=>{
if(er&&!kc)cH();vw=[er,st,ti,bi,op,kc,b2];$('share-main').dataset.shareState=st;
if(!er){hd('ep',1);$('sb').className=op?`c ${op}`:'c';hd('sb',0);tx('status-title',t[ti]);tx('status-body',bi!==null?t[bi]+(b2!==null?' '+t[b2]:''):'');return;}
hd('sb',1);hd('rp',kc?0:1);hd('ep',0);tx('error-title',st==='legal-takedown'?`HTTP 451 — ${t[ti]}`:t[ti]);
const b=bi!==null?t[bi]+(st==='legal-takedown'?' (ShareLinkDisabledLegal)':st==='udp-blocked'?' (OutOfBandUdpBlocked)':''):'';
tx('error-body',b&&op?`${b} (${op})`:b||op);const q=st==='udp-blocked'||st==='error';hd('ea',!(q&&dp));if(q&&dp)$('edl').href=dp;
};
const stE=async r=>{const s=r.status,q=async(a,b,c,d)=>(await dr(r),sh(1,a,b,c,d),1);return s===451?q('legal-takedown',23,24):s===404||s===410?q('expired-or-revoked',25,26):r.ok?0:q('error',33,null,`HTTP ${s}`);};
const cR=()=>sh(0,'ready',14,22,'w');
const onE=(e,rd)=>{const s=String(e?.message||e);if(s.includes(`${P}shareLinkExpiredOrRevoked]`))sh(1,'expired-or-revoked',25,26);else if(s.includes(`${P}outOfBandUdpBlocked]`))sh(1,'udp-blocked',27,28,'',h?1:0);else if(BC.test(s))sh(1,'invalid',29,32,rd?s:'');else sh(1,'error',33,null,s,h?1:0);};
const rM=()=>{
const rw=mt?.mode==='rawCiphertext',ex=mt?.expiresAtUnixMs??exM;
tx('meta-filename-val',nm);tx('msz',mt?fmt(tot,t[34]):rm?`Opens: ${rm}`:'—');tx('meta-mode-val',mt?(rw?t[6]:t[16]):'P2P');
tx('mex',typeof ex==='number'?new Date(ex).toLocaleString(lang):t[17]);hd('raw-warning',!rw);hd('rel',!mt?.expectedBlake3EtagHex);
if(rw&&mt?.expectedBlake3EtagHex)tx('raw-etag-val',`BLAKE3 ETag: ${mt.expectedBlake3EtagHex}`);
if(dp)$(DB).href=dp;tx('db',ab?t[19]:t[18]);
};
on('lang-select','change',e=>{if(!LG.includes(e.target.value))return;lang=e.target.value;rS(lang);sh(...vw);rM();if($('sa'))$('sa').textContent=`${t[18]}: ${nm}`;});
const cp=async b=>{try{await navigator.clipboard.writeText(location.href);const p=b.textContent;b.textContent=t[20];setTimeout(()=>{b.textContent=p;},2e3);}catch(_){}};
on('t10','click',()=>cp($('t10')));on('ecp','click',()=>cp($('ecp')));
const by=()=>{ab?.abort();ab=null;cH();rB();try{scrubOobWebrtcCaches();}catch(_){}};
['pagehide','beforeunload'].map(e=>addEventListener(e,by));
sh(0,'loading',13,null);
if(!SR.test(id))return sh(1,'invalid',29,31);if(!FR.test(fg))return sh(1,'invalid',29,30);
let hr;try{hr=await fetch(su,fO('HEAD'));}catch(e){return sh(1,'error',33,null,String(e?.message||e));}
if(await stE(hr))return;
const eh=hr.headers.get('x-s3nomi-share-expires-at-ms');if(eh&&/^\d+$/.test(eh))exM=+eh;rm=hr.headers.get('x-s3nomi-share-remaining-opens');
const SP=()=>window.showSaveFilePicker;
hd('rp',0);hd('ep',1);rM();sh(0,'ready',14,SP()?15:rm==='1'?36:35,SP()?'o':'w',0,SP()||rm!=='1'?null:35);
on('t8','click',()=>ab?.abort());
on('db','click',async()=>{
if(ab||streamBusy)return;if(bu){$('sa')?.click();return;}streamBusy = true;$('db').disabled=1;const ps=[];let w=null,rb=null;
if(SP()&&h){try{w=await(await SP()({suggestedName:nm})).createWritable();}catch(e){if(e?.name==='AbortError'){streamBusy=0;$('db').disabled=0;return sh(0,'ready',14,42,'o');}w=null;}}
ab=new AbortController();hd('t8',0);sh(0,'downloading',19,null);
try{
if(!h){
await initOob('/pkg-oob/s3nomi_oob_wasm_bg.wasm');s3nomi_oob_get_rust_content_hash();wr0=1;
if(!await probeShareWebrtcReachability(ab.signal,null))return sh(1,'udp-blocked',27,28);
if(ab.signal.aborted)return cR();
if(!SP())if(!w&&rm==='1'&&!ok1){if(dp){const b=$(DB);b.href=dp;b.hidden=0;b.className='btn p';}ok1=1;return sh(0,'ready',14,37,'w',0,35);}
const res=await fetch(su,fO('GET'));
if(res.status === 451)return await dr(res),sh(1,'legal-takedown',23,24);if(await stE(res))return;
rb=await rdB(res);//capsule_b64
mt=openSealedShareCapsule(rb,id,fg,Date.now());h=mt.handle;rb.fill(0);rb=null;
tot=mt.mode==='v3Subkey'&&typeof mt.plaintextSize==='number'?mt.plaintextSize:mt.fileLength;
nm=(mt.displayFilename||'').replace(CR,'').trim().slice(0,255)||(mt.mode==='rawCiphertext'?'shared-object.s3nomi-enc':SN);rM();
if(ab.signal.aborted)return cR();
if(SP()){try{w=await(await SP()({suggestedName:nm})).createWritable();}catch(e){if(/^(Abort|NotAllowed|Security)Error$/.test(e?.name||''))return sh(0,'ready',14,42,'o');w=null;}}
}
if(!w&&tot>BCAP)return sh(1,'error',33,35,`${fmt(tot,t[34])} > ${fmt(BCAP,t[34])}`,1);
hd('pw',0);$('dp').max=Math.max(1,tot);const pg=rx=>{$('dp').value=Math.min($('dp').max,rx);tx('pt',`${fmt(rx,t[34])} / ${fmt(tot,t[34])}`);};let rx=0;pg(0);
await streamSharedObject(h,async ch=>{const c=new Uint8Array(ch);ch.fill(0);rx+=c.byteLength;pg(rx);if(!w&&rx>BCAP){c.fill(0);throw new Error(`>${BCAP}B`);}if(w){try{await w.write(c);}finally{c.fill(0);}}else ps.push(c);},ab.signal);
if(w){await w.close();w=null;sh(0,'complete',21,null,'o');}else{rB();bu=URL.createObjectURL(new Blob(ps,{type:'application/octet-stream'}));sc(ps);sh(0,'complete',21,null,'o');const a=D.createElement('a');a.id='sa';a.className='btn p';a.href=bu;a.download=nm;a.rel='noopener';a.textContent=`${t[18]}: ${nm}`;$('sb').appendChild(a);a.click();}
if(rm==='1')hd('db',1);cH();
}catch(e){if(String(e?.message||e).includes(`${P}cancelled]`)||ab?.signal.aborted)cR();else onE(e,1);}
finally{if(w){await w.abort().catch(()=>{});w=null;}rb?.fill(0);sc(ps);streamBusy=0;ab=null;hd('t8',1);$('db').disabled=0;rM();}
});
}
main();