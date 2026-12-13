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
async function readBounded(res,max=MAX_PUBLIC_SHARE_CAPSULE_RESPONSE_BYTES){
  const fail=()=>{throw new Error(`${P}shareCapsuleInvalid] >8192B`);},cl=res.headers.get('content-length');
  if(cl!==null&&(!/^\d+$/.test(cl.trim())||+cl.trim()>max)){await drop(res);fail();}
  if(!res.body?.getReader){const b=new Uint8Array(await res.arrayBuffer());if(b.byteLength>max){b.fill(0);fail();}return b;}
  const r=res.body.getReader(),buf=new Uint8Array(max);let tot=0;
  try{for(;;){const{value,done}=await r.read();if(done)break;if(!value?.byteLength)continue;if(tot+value.byteLength>max){value.fill(0);await r.cancel().catch(()=>{});fail();}buf.set(value,tot);tot+=value.byteLength;value.fill(0);}const o=buf.slice(0,tot);buf.fill(0);return o;}catch(e){buf.fill(0);throw e;}
}
let wasmReady=false,t=[];
function installSsrf(){
  const p=window.RTCPeerConnection?.prototype,sym=Symbol.for('s3nomi.share.ssrf');
  if(!p||p[sym])return;
  for(const[k,pick]of[['setRemoteDescription',(d)=>typeof d?.sdp==='string'?d.sdp:''],['addIceCandidate',(c)=>typeof c?.candidate==='string'?c.candidate:typeof c==='string'?c:'']]){
    const orig=p[k];
    p[k]=function(a,...r){
      try{const s=pick(a);if(s){if(!wasmReady)throw new Error(`${P}invalidEndpoint] WebRTC blocked`);validateShareSdpAndIce(s);}}
      catch(err){return Promise.reject(err);}
      return orig.call(this,a,...r);
    };
  }
  Object.defineProperty(p,sym,{value:true});
}
function renderStrings(lang){
  t=(L[lang]||L.en).split('|');document.documentElement.lang=lang;document.documentElement.dir=RTL.has(lang)?'rtl':'ltr';document.title=t[0];
  for(let i=0;i<=8;i++)txt(`t${i}`,t[i]);
  txt('deep-link-btn',txt('edl',t[9]));txt('t10',txt('ecp',t[10]));txt('opsec-title',t[11]);txt('opsec-body',t[12]);$('lang-select').value=lang;
}
async function main(){
  let lang=detectLang(),handle=0,abort=null,streamBusy=false,meta,view,tot=0,name='';
  renderStrings(lang);installSsrf();
  const m=(location.pathname||'').match(/^\/s\/(sh_[A-Za-z0-9_-]+)\/?$/),shareId=m?m[1]:Q.get('id')||'',frag=(location.hash||'').replace(/^#/,'');
  const deep=SHARE_RE.test(shareId)&&FRAG_RE.test(frag)?`s3nomi://share/${shareId}#${frag}`:null;
  const closeH=()=>{if(handle){try{closeShareCapsule(handle);}catch(_){}handle=0;}};
  const show=(err,st,ti,bi,opt='')=>{
    if(err)closeH();
    view=[err,st,ti,bi,opt];$('share-main').dataset.shareState=st;
    if(!err){$('sb').className=opt?`c ${opt}`:'c';hid('sb',0);txt('status-title',t[ti]);txt('status-body',bi!==null?t[bi]:'');return;}
    hid('sb',hid('rp',1));hid('ep',0);
    txt('error-title',st==='legal-takedown'?`HTTP 451 — ${t[ti]}`:t[ti]);
    const b=bi!==null?t[bi]+(st==='legal-takedown'?' (ShareLinkDisabledLegal)':st==='udp-blocked'?' (OutOfBandUdpBlocked)':''):'';
    txt('error-body',b&&opt?`${b} (${opt})`:b||opt);
    const dp=st==='udp-blocked'||st==='error';hid('ea',!(dp&&deep));if(dp&&deep)$('edl').href=deep;
  };
  const onErr=(e,rawDet)=>{
    const s=String(e?.message||e);
    if(s.includes(`${P}shareLinkExpiredOrRevoked]`))show(1,'expired-or-revoked',25,26);
    else if(s.includes(`${P}outOfBandUdpBlocked]`))show(1,'udp-blocked',27,28);
    else if(BAD_CAP.test(s))show(1,'invalid',29,32,rawDet?s:'');
    else show(1,'error',33,null,s);
  };
  const renderMeta=()=>{
    const isRaw=meta.mode==='rawCiphertext';
    txt('meta-filename-val',name);txt('msz',fmt(tot,t[34]));txt('meta-mode-val',isRaw?t[6]:t[16]);
    txt('mex',typeof meta.expiresAtUnixMs==='number'?new Date(meta.expiresAtUnixMs).toLocaleString(lang):t[17]);
    hid('raw-warning',!isRaw);hid('rel',!meta.expectedBlake3EtagHex);
    if(isRaw&&meta.expectedBlake3EtagHex)txt('raw-etag-val',`BLAKE3 ETag: ${meta.expectedBlake3EtagHex}`);
    if(deep)$('deep-link-btn').href=deep;
    txt('db',abort?t[19]:t[18]);
  };
  on('lang-select','change',(ev)=>{if(!LANGS.includes(ev.target.value))return;lang=ev.target.value;renderStrings(lang);show(...view);if(meta)renderMeta();});
  const cp=async(b)=>{try{await navigator.clipboard.writeText(location.href);const p=b.textContent;b.textContent=t[20];setTimeout(()=>{b.textContent=p;},2e3);}catch(_){}};
  on('t10','click',()=>cp($('t10')));on('ecp','click',()=>cp($('ecp')));
  const bye=()=>{abort?.abort();abort=null;closeH();try{scrubOobWebrtcCaches();}catch(_){}};
  for(const ev of['pagehide','beforeunload'])addEventListener(ev,bye);
  show(0,'loading',13,null);
  if(!SHARE_RE.test(shareId))return show(1,'invalid',29,31);
  if(!FRAG_RE.test(frag))return show(1,'invalid',29,30);
  let res;
  try{res=await fetch(`/_s3nomi/shares/${encodeURIComponent(shareId)}`,{method:'GET',credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer'});}
  catch(e){return show(1,'error',33,null,String(e?.message||e));}
  if(res.status === 451)return await drop(res),show(1,'legal-takedown',23,24);
  if(res.status===404||res.status===410)return await drop(res),show(1,'expired-or-revoked',25,26);
  if(!res.ok){
    let code='';try{const eb=await readBounded(res);code=JSON.parse(new TextDecoder().decode(eb))?.code||'';eb.fill(0);}catch(_){}
    return code==='ShareLinkDisabledLegal'?show(1,'legal-takedown',23,24):show(1,'error',33,null,`HTTP ${res.status}`);
  }
  let raw=null;
  try{
    raw=await readBounded(res); // Binary S3S\x01 or capsule_b64 JSON unwrapped in WASM.
    await initOob('/pkg-oob/s3nomi_oob_wasm_bg.wasm');s3nomi_oob_get_rust_content_hash();
    wasmReady=true;meta=openSealedShareCapsule(raw,shareId,frag,Date.now());handle=meta.handle;
    tot=meta.mode==='v3Subkey'&&typeof meta.plaintextSize==='number'?meta.plaintextSize:meta.fileLength;
    name=(meta.displayFilename||'').replace(CTL_RE,'').trim().slice(0,255)||(meta.mode==='rawCiphertext'?'shared-object.s3nomi-enc':'shared-object.bin');
  }catch(e){return onErr(e,0);}finally{raw?.fill(0);}
  hid('rp',0);hid('ep',1);renderMeta();show(0,'ready',14,15,'o');
  on('t8','click',()=>abort?.abort());
  on('db','click',async()=>{
    if(!handle||!meta||abort||streamBusy)return;
    streamBusy = true;$('db').disabled=1;
    const parts=[];let wr=null;
    if(window.showSaveFilePicker){
      try{wr=await(await window.showSaveFilePicker({suggestedName:name})).createWritable();}
      catch(e){if(e?.name==='AbortError'){streamBusy=false;$('db').disabled=!handle;return;}wr=null;}
    }
    abort=new AbortController();hid('t8',0);hid('pw',0);$('dp').max=Math.max(1,tot);
    const prog=(rx)=>{$('dp').value=Math.min($('dp').max,rx);txt('pt',`${fmt(rx,t[34])} / ${fmt(tot,t[34])}`);};
    let rx=0;prog(0);renderMeta();show(0,'downloading',19,null);
    try{
      await streamSharedObject(handle,async(chunk)=>{
        const copy=new Uint8Array(chunk);chunk.fill(0);rx+=copy.byteLength;prog(rx);
        if(wr){try{await wr.write(copy);}finally{copy.fill(0);}}else parts.push(copy);
      },abort.signal);
      if(wr){await wr.close();wr=null;}
      else{
        const u=URL.createObjectURL(new Blob(parts,{type:'application/octet-stream'})),a=document.createElement('a');
        scrub(parts);a.href=u;a.download=name;a.rel='noopener';
        document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),1e4);
      }
      show(0,'complete',21,null,'o');closeH();
    }catch(e){
      if(wr)await wr.abort().catch(()=>{});
      if(String(e?.message||e).includes(`${P}cancelled]`)||abort.signal.aborted)show(0,'ready',14,22,'w');
      else onErr(e,1);
    }finally{scrub(parts);streamBusy=false;abort=null;hid('t8',1);$('db').disabled=!handle;if(meta)renderMeta();}
  });
}
main();
