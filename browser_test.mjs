import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const source=readFileSync(new URL('./web/app.js',import.meta.url),'utf8');
const html=readFileSync(new URL('./web/index.html',import.meta.url),'utf8');
const settle=()=>new Promise(resolve=>setImmediate(resolve));
function browser({supported=false,reply,writeText,dataset={}}={}) {
 const elements=new Map(), calls=[], clipboard=[];
 const listeners = {};
 const document={hidden:false,addEventListener(name,fn){listeners[name]=fn;},getElementById(id){
  if(!elements.has(id)) {
   const attributes=new Map(); let content='';
   elements.set(id, {dataset:id==='card'?{...dataset}:{}, style:{}, hidden:false, writes:0, value:'',
    get textContent(){return content;}, set textContent(value){this.writes++;content=value;},
    setAttribute(name,value){attributes.set(name,value);},removeAttribute(name){attributes.delete(name);},getAttribute(name){return attributes.get(name)??null;},
    focus(){document.activeElement=this;},closest(){return null;}
   });
  }
  return elements.get(id);
 }};
 const crypto={getRandomValues(buf){for(let i=0;i<buf.length;i++)buf[i]=i+1;return buf;}};
 const context=vm.createContext({document, crypto, URL, URLSearchParams, navigator:supported?{locks:{request:async(_name,fn)=>fn()},clipboard:{writeText:async text=>{clipboard.push(text);if(writeText)await writeText(text);}}}:{}, AbortSignal, setTimeout, setInterval(){}, fetch:async(url,options)=>{
  let data=options.body; try{data=JSON.parse(options.body);}catch{} calls.push({url,options,data});
  const response=reply?await reply(url,data,options):{device_auth_id:'id',user_code:'code'};
  return {ok:!response.error,status:response.httpStatus || (response.error?409:200),json:async()=>response,clone(){return this;},headers:{get(){return response.retryAfter || null;}}};
 }});
 vm.runInContext(source,context);
 return {context,calls,elements,clipboard,document,listeners,run:code=>vm.runInContext(code,context)};
}
test('device transport creates and polls directly to OpenAI with no cookies',async()=>{
 const {run,calls}=browser();
 await run('browserAuth.create()');
 await run('browserAuth.poll({device_auth_id:"id",user_code:"code"})');
 assert.deepEqual(calls.map(c=>c.url),['https://auth.openai.com/api/accounts/deviceauth/usercode','https://auth.openai.com/api/accounts/deviceauth/token']);
 for(const c of calls){assert.equal(c.options.credentials,'omit');assert.equal(c.options.referrerPolicy,'no-referrer');assert.equal(c.options.method,'POST');}
 assert.equal(calls[0].data.client_id,'app_EMoamEEZ73f0CkXaXp7hrann');
 assert.equal(calls[1].data.device_auth_id,'id');
});
test('terminal diagnostics are literal text and offer explicit reset',()=>{
 const b=browser();
 for(const status of ['error','operator-review']) {
  b.run(`show({status:${JSON.stringify(status)},message:'Checking CPA inventory failed: HTTP 403 (Forbidden). <img src=x onerror=alert(1)>'})`);
  assert.match(b.elements.get('status').textContent,/Checking CPA inventory failed: HTTP 403/);
  assert.match(b.elements.get('status').textContent,/<img src=x/);
  assert.equal(b.elements.get('start').hidden,false);
  assert.match(b.elements.get('status').textContent,/Reset/);
  assert.equal(b.elements.get('instructions').hidden,true);
 }
});
test('OpenAI failures show operation and status, never upstream body',async()=>{
 const b=browser({reply:()=>({error:{message:'<html>SECRET member@example.test</html>'}})});
 await assert.rejects(b.run('browserAuth.create()'),e=>/Creating OpenAI sign-in code failed: HTTP 409/.test(e.message)&&!e.message.includes('SECRET'));
 await assert.rejects(b.run('browserAuth.poll({})'),e=>/Checking OpenAI device approval failed: HTTP 409/.test(e.message)&&!e.message.includes('member@'));
});
test('unsupported browser does not initialize or create a code',()=>{
 const {calls,elements}=browser();assert.equal(calls.length,0);assert.match(elements.get('status').textContent,/Web Locks/);
});
test('approval sends only transient proof to Go, never token endpoint from JS',()=>{
 assert.match(source,/AuthorizationCode:approved.authorization_code,Verifier:approved.code_verifier/);
 assert.doesNotMatch(source,/localStorage\s*[.\[]|sessionStorage\s*[.\[]|access_token|refresh_token|\/oauth\/token/);
});
test('expiry hides code and stops polling until explicit restart rotates CSRF',async()=>{
 const b=browser({supported:true,reply:url=>url==='/restart'?{status:'idle',csrf:'new-csrf'}:{status:'expired',csrf:'old-csrf',user_code:'STALE'}});
 await settle();
 assert.equal(b.elements.get('instructions').hidden,true);
 assert.equal(b.elements.get('code').textContent,'');
 assert.equal(b.elements.get('start').textContent,'Reset session to review access');
 await b.run('tick()'); assert.equal(b.calls.length,1);
 await b.elements.get('start').onclick();
 assert.deepEqual(b.calls.map(c=>c.url),['/session','/restart']);
 assert.equal(b.calls[1].data.CSRF,'old-csrf');
 assert.equal(b.elements.has('consent'),false);
 assert.equal(b.elements.get('start').disabled,false);
 assert.equal(b.run('csrf'),'new-csrf');
});
test('lost cookie state shows service-updated warning without silently creating a session',async()=>{
 const b=browser({supported:true,reply:url=>url==='/restart'?{status:'idle',csrf:'recovered'}:{error:{code:'session_lost',message:'Service updated. Contact the operator if saving.'}}});
 await settle(); await b.run('tick()');
 assert.equal(b.calls.length,1); assert.match(b.elements.get('status').textContent,/Service updated/);
 assert.doesNotMatch(b.elements.get('status').textContent,/reload/i);
 assert.equal(b.elements.get('start').textContent,'Reset session to review access');
 await b.elements.get('start').onclick();
 assert.equal(b.calls[1].url,'/restart'); assert.equal(b.run('csrf'),'recovered');
});
test('stale tab synchronizes current session but never redelivers stale approval',async()=>{
 let sessions=0;
 const b=browser({supported:true,reply:url=>{
  if(url==='/session') return ++sessions===1?{status:'waiting',csrf:'old',user_code:'CODE'}:{status:'saving',csrf:'other-tab'};
  if(url==='/status') return {status:'waiting',csrf:'old',user_code:'CODE'};
  if(url==='/poll') return {status:'waiting',lease:'proof',device_auth_id:'device',user_code:'CODE'};
  if(url.startsWith('https:')) return {authorization_code:'approval',code_verifier:'verifier'};
  if(url==='/approved') return {error:{code:'session_changed',message:'Another tab changed session.'}};
  throw new Error('unexpected '+url);
 }});
 await settle(); await b.run('tick()');
 assert.equal(b.calls.filter(c=>c.url==='/approved').length,1);
 assert.equal(sessions,2); assert.equal(b.run('csrf'),'other-tab');
 assert.match(b.elements.get('status').textContent,/Saving/);
 assert.equal(b.elements.get('start').disabled,true); assert.equal(b.elements.get('instructions').hidden,true);
});
test('expiry conflict checks existing save without presenting a restart',async()=>{
 let sessions=0;
 const b=browser({supported:true,reply:url=>{
  if(url==='/session') return ++sessions===1?{status:'waiting',csrf:'one',user_code:'CODE'}:{status:'verifying',csrf:'one'};
  if(url==='/status') return {error:{code:'session_expired',message:'Authorization ended.'}};
  throw new Error('must not create or poll');
 }});
 await settle(); await b.run('tick()');
 assert.match(b.elements.get('status').textContent,/Checking that CPA/);
 assert.equal(b.elements.get('start').disabled,true);
 assert.equal(b.elements.get('code').textContent,'');
});
test('terminal states hide device code and offer reset only when allowed',async()=>{
 for(const status of ['complete','duplicate','operator-review','error']) {
  const b=browser({supported:true,reply:()=>({status,csrf:'one',user_code:'STALE'})});
  await settle(); await b.run('tick()');
  assert.equal(b.calls.length,1); assert.equal(b.elements.get('start').disabled,status==='complete');
  assert.equal(b.elements.get('instructions').hidden,true); assert.equal(b.elements.get('code').textContent,'');
 }
});

test('idle initialization and status checks never automatically start sign-in', async()=>{
 const b=browser({supported:true,reply:()=>({status:'idle',csrf:'one'})});
 await settle(); await b.run('tick()');
 assert.deepEqual(b.calls.map(c=>c.url),['/session','/status']);
 assert.equal(b.elements.get('start').disabled,false);
 await b.elements.get('start').onclick();
 const start=b.calls.find(c=>c.url==='/start');
 assert.equal(start.data.Consent,true);
});
test('all flow states have clear headings, actions and code visibility', async()=>{
 for(const status of ['idle','creating','waiting','saving','verifying','complete','duplicate','operator-review','error','expired']) {
  const b=browser({supported:true,reply:()=>({status,csrf:'one',user_code:'CODE'})});
  await settle();
  assert.ok(b.elements.get('state-title').textContent);
  assert.ok(b.elements.get('status').textContent);
  assert.equal(b.elements.get('instructions').hidden,status!=='waiting');
  assert.equal(b.elements.get('start').disabled,!['idle','expired','error','operator-review','duplicate'].includes(status));
 }
});
test('explicit authorization, progressive disclosure and exact stopping-access text',()=>{
 assert.doesNotMatch(html,/type="checkbox"|id="consent"/);
 assert.match(html,/By selecting Start, you allow this operator/);
 assert.match(html,/<details class="learn-more">\s*<summary>How access works<\/summary>/);
 assert.doesNotMatch(html,/<details[^>]*\sopen[\s>]/);
 assert.doesNotMatch(html,/stores and refreshes credentials|never enter your OpenAI password here|until you revoke it|Only continue if you trust|it does not test actual Codex requests/);
 assert.match(html,/<h1 id="title">Connect \{\{PROVIDER_NAME\}\}<\/h1>/);
 assert.doesNotMatch(html,/<p class="kicker">|<p class="operator">/);
 assert.match(html,/operator controls how your \{\{PROVIDER_NAME\}\} access/);
 assert.match(html,/<p><strong>How to stop access\?<\/strong> \{\{REVOKE_HINT\}\}<\/p>/);
 assert.doesNotMatch(html,/security settings|removing.*stored|promise of revocation|Ask the operator about/);
 assert.match(html,/Opening the page alone does not approve access/);
 assert.match(html,/aria-live="polite"/);
});

const waiting={status:'waiting',csrf:'one',user_code:'CURRENT'};
function assertGate(b,unlocked) {
 const link=b.elements.get('open-signin');
 assert.equal(link.getAttribute('aria-disabled'),String(!unlocked));
 assert.equal(link.getAttribute('href'),unlocked?'https://auth.openai.com/codex/device':null);
 assert.equal(link.tabIndex,unlocked?0:-1);
}
test('OpenAI link is locked until Copy succeeds for the current code, navigation never approves',async()=>{
 const b=browser({supported:true,reply:()=>waiting}); await settle();
 assertGate(b,false);
 let prevented=false;
 b.elements.get('open-signin').onclick({preventDefault(){prevented=true;}});
 assert.equal(prevented,true);
 await b.elements.get('copy').onclick();
 assert.deepEqual(b.clipboard,['CURRENT']); assertGate(b,true);
 assert.match(b.elements.get('copy-feedback').textContent,/Code copied/);
 b.elements.get('open-signin').onclick({preventDefault(){throw Error('successful copy must unlock');}});
 assert.deepEqual(b.calls.map(c=>c.url),['/session']);
 assert.equal(b.elements.get('task').dataset.state,'waiting');
});
test('clipboard failure or missing API keeps OpenAI locked and gives retry advice',async()=>{
 let fail=true;
 const b=browser({supported:true,reply:()=>waiting,writeText:()=>{if(fail)throw Error('Permission denied');}}); await settle();
 await b.elements.get('copy').onclick(); assertGate(b,false);
 assert.equal(b.elements.get('copy').getAttribute('aria-disabled'),'false');
 assert.match(b.elements.get('copy-feedback').textContent,/Allow clipboard access.*Copy code to retry/);
 fail=false; await b.elements.get('copy').onclick(); assertGate(b,true);
 // A new failed copy must not retain an earlier successful gate.
 b.run('navigator.clipboard = undefined');
 await b.elements.get('copy').onclick(); assertGate(b,false);
 assert.match(b.elements.get('copy-feedback').textContent,/stays locked/);
});
test('code and session changes each require a successful re-copy, same polls do not',async()=>{
 const b=browser({supported:true,reply:()=>waiting}); await settle();
 await b.elements.get('copy').onclick();
 const statusWrites=b.elements.get('status').writes;
 const copyWrites=b.elements.get('copy-feedback').writes;
 await b.run('show({status:"waiting",csrf:"one",user_code:"CURRENT"})');
 assertGate(b,true);
 assert.equal(b.elements.get('status').writes,statusWrites);
 assert.equal(b.elements.get('copy-feedback').writes,copyWrites);
 await b.run('show({status:"waiting",csrf:"one",user_code:"OTHER"})'); assertGate(b,false);
 await b.elements.get('copy').onclick(); assertGate(b,true);
 await b.run('show({status:"waiting",csrf:"two",user_code:"OTHER"})'); assertGate(b,false);
 await b.elements.get('copy').onclick(); assertGate(b,true);
 await b.run('show({status:"saving",csrf:"two"})'); assertGate(b,false);
 assert.equal(b.elements.get('instructions').hidden,true);
});
test('late clipboard success never unlocks a changed session or code',async()=>{
 for(const change of [
  'show({status:"waiting",csrf:"one",user_code:"NEW"})',
  'show({status:"waiting",csrf:"two",user_code:"CURRENT"})',
  'show({status:"expired",csrf:"one"}); show({status:"waiting",csrf:"one",user_code:"CURRENT"})'
 ]) {
  let resolve;
  const b=browser({supported:true,reply:()=>waiting,writeText:()=>new Promise(r=>resolve=r)}); await settle();
  const copying=b.elements.get('copy').onclick(); assertGate(b,false);
  await b.run(change); resolve(); await copying; assertGate(b,false);
  assert.equal(b.elements.get('copy').getAttribute('aria-disabled'),'false');
 }
});
test('transport interruption is not a terminal save error; checking restores state but requires re-copy',async()=>{
 const b=browser({supported:true,reply:()=>waiting}); await settle();
 await b.elements.get('copy').onclick();
 await b.run('failure(new TypeError("Failed to fetch"))');
 assertGate(b,false); assert.equal(b.elements.get('task').dataset.state,'network');
 assert.match(b.elements.get('status').textContent,/result is unknown/);
 assert.equal(b.elements.get('resume').hidden,false);
 assert.equal(b.elements.get('start').hidden,true);
 await b.elements.get('resume').onclick(); assertGate(b,false);
 await b.run('failure(Object.assign(new Error("OpenAI request failed"),{code:"openai_request_failed"}))');
 assert.equal(b.elements.get('task').dataset.state,'openai_request_failed');
 assert.match(b.elements.get('status').textContent,/OpenAI request failed/);
 // DOMException timeout numeric codes are transport failures, not server errors.
 await b.run('failure(Object.assign(new Error("aborted"),{code:23}))');
 assert.equal(b.elements.get('task').dataset.state,'network');
});
test('foreground status updates continue during a long provider cooldown',async()=>{
 for(const status of ['expired','complete','idle']) {
  const cooling={...waiting,until:new Date(Date.now()+90001000).toISOString(),interval:90001};
  const b=browser({supported:true,reply:url=>url==='/status'?{...cooling,status}:cooling}); await settle();
  await b.run('tick()');
  assert.equal(b.elements.get('task').dataset.state,status);
  assert.equal(b.calls.filter(c=>c.url==='/status').length,1);
  assert.equal(b.calls.filter(c=>c.url==='/poll').length,0);
 }
});
test('hidden tabs initiate no automatic requests and resume from server deadline',async()=>{
 const future = new Date(Date.now()+60000).toISOString();
 const b=browser({supported:true,reply:()=>({...waiting,until:future,interval:60})}); await settle();
 b.document.hidden=true;
 const count=b.calls.length;
 await b.run('tick()'); await b.run('syncSession()');
 await assert.rejects(b.run('browserAuth.poll({})'));
 assert.equal(b.calls.length,count);
 b.document.hidden=false;
 await b.listeners.visibilitychange();
 await settle();
 assert.equal(b.calls.length,count+2);
 assert.equal(b.calls.at(-1).url,'/status');
 b.run('countdown()');
 assert.equal(b.elements.get('poll-seconds').textContent,'60');
 assert.equal(b.elements.get('poll-label').textContent,'Next sign-in check');
});
test('an in-flight approval is delivered even after the tab becomes hidden',async()=>{
 let resolve;
 const b=browser({supported:true,reply:async url=>{
  if(url==='/session'||url==='/status')return {...waiting,until:new Date(0).toISOString()};
  if(url==='/poll')return {...waiting,lease:'claim',interval:3,poll_until:new Date(Date.now()+20000).toISOString()};
  if(url.startsWith('https:'))return await new Promise(r=>{resolve=r;});
  if(url==='/approved')return {status:'saving'};
  throw Error(url);
 }}); await settle();
 const tick=b.run('tick()'); await settle();
 assert.equal(b.elements.get('poll-label').textContent,'Checking your sign-in');
 b.document.hidden=true;
 resolve({authorization_code:'proof',code_verifier:'verifier'});
 await tick;
 assert.equal(b.calls.at(-1).url,'/approved');
 assert.equal(b.elements.get('poll-countdown').hidden,true);
 const count=b.calls.length; await b.run('tick()'); assert.equal(b.calls.length,count);
});
test('another tab refreshes an active lease without trying to duplicate its check',async()=>{
 const active={...waiting,until:new Date(0).toISOString(),poll_until:new Date(Date.now()+20000).toISOString()};
 const b=browser({supported:true,reply:url=>{
  if(url==='/session'||url==='/status')return active;
  throw Error(url);
 }}); await settle();
 await b.run('tick()');
 assert.equal(b.calls.at(-1).url,'/status');
 assert.equal(b.calls.some(c=>c.url==='/poll'),false);
 assert.equal(b.elements.get('poll-label').textContent,'Checking your sign-in');
});
test('provider rate limits respect numeric and dated Retry-After without replay',async()=>{
 for (const retryAfter of ['17',new Date(Date.now()+30000).toUTCString()]) {
  const b=browser({reply:()=>({httpStatus:429,error:'rate_limited',retryAfter})});
  const result=await b.run('browserAuth.poll({})');
  assert.equal(result.pending,true); assert.equal(result.slow,true);
  assert.ok(result.interval>=17);
  assert.equal(b.calls.length,1);
 }
});
test('hiding during status sync does not initiate a poll',async()=>{
 let resolve;
 const b=browser({supported:true,reply:async url=>{
  if(url==='/session')return {...waiting,until:new Date(0).toISOString()};
  if(url==='/status')return await new Promise(r=>{resolve=r;});
  throw Error(url);
 }}); await settle();
 const pending=b.run('tick()'); await settle(); b.document.hidden=true;
 resolve({...waiting,until:new Date(0).toISOString()}); await pending;
 assert.equal(b.calls.at(-1).url,'/status');
});
test('hiding while claiming a check releases it without contacting OpenAI',async()=>{
 let resolve;
 const b=browser({supported:true,reply:async url=>{
  if(url==='/session'||url==='/status')return {...waiting,until:new Date(0).toISOString()};
  if(url==='/poll')return await new Promise(r=>{resolve=r;});
  if(url==='/pending')return {...waiting,until:new Date(Date.now()+3000).toISOString()};
  throw Error(url);
 }}); await settle();
 const pending=b.run('tick()'); await settle(); b.document.hidden=true;
 resolve({...waiting,lease:'claim'}); await pending;
 assert.equal(b.calls.at(-1).url,'/pending');
 assert.equal(b.calls.some(c=>c.url.startsWith('https:')),false);
});
test('pending result releases its exact lease without a 20 second cooldown',async()=>{
 const b=browser({supported:true,reply:url=>{
  if(url==='/session'||url==='/status')return {...waiting,until:new Date(0).toISOString()};
  if(url==='/poll')return {...waiting,lease:'claim',interval:5,poll_until:new Date(Date.now()+20000).toISOString()};
  if(url.startsWith('https:'))return {error:'slow_down'};
  if(url==='/pending')return {...waiting,interval:10,until:new Date(Date.now()+10000).toISOString()};
  throw Error(url);
 }}); await settle();
 await b.run('tick()');
 assert.equal(b.calls.at(-1).url,'/pending');
 assert.equal(b.calls.at(-1).data.Lease,'claim');
 assert.equal(b.calls.at(-1).data.Interval,10);
 assert.equal(b.elements.get('poll-label').textContent,'Next sign-in check');
 assert.equal(b.elements.get('poll-seconds').textContent,'10');
});
test('state-specific actions require review after terminal reset',async()=>{
 for(const status of ['idle','creating','waiting','saving','verifying','complete','duplicate','operator-review','error','expired']) {
  const b=browser({supported:true,reply:()=>({...waiting,status})}); await settle();
  assert.equal(b.elements.get('disclosure').hidden,status!=='idle');
  assert.equal(b.elements.get('start').hidden,!['idle','expired','error','operator-review','duplicate'].includes(status));
  assert.equal(b.elements.get('resume').hidden,true);
  assert.equal(b.calls.some(c=>c.url==='/start'),false);
 }
});
test('pkce-paste provider opens hosted auth URL and submits pasted code',async()=>{
 const b=browser({
  supported:true,
  dataset:{provider:'claude',mode:'pkce-paste',apiBase:'/claude',providerName:'Claude Code',vendor:'Anthropic',destination:'https://claude.ai/oauth/authorize'},
  reply:(url,data)=>{
   if(url==='/claude/session') return {status:'idle',csrf:'cl-csrf'};
   if(url==='/claude/start') return {status:'waiting',csrf:'cl-csrf',auth_url:'https://claude.ai/oauth/authorize?state=abc',destination:'https://claude.ai/oauth/authorize'};
   if(url==='/claude/approved') {
    if(data.AuthorizationCode==='bad') return {httpStatus:400,error:{code:'invalid_code',message:'Invalid code.'}};
    return {status:'saving',csrf:'cl-csrf'};
   }
   throw new Error('unexpected '+url);
  }
 });
 await settle();
 await b.elements.get('start').onclick();
 assert.equal(b.elements.get('paste-instructions').hidden,false);
 assert.equal(b.elements.get('instructions').hidden,true);
 assert.equal(b.elements.get('open-auth').getAttribute('href'),'https://claude.ai/oauth/authorize?state=abc');
 b.document.getElementById('auth-code').value='https://platform.claude.com/oauth/code/callback';
 await b.elements.get('submit-code').onclick();
 assert.match(b.elements.get('paste-feedback').textContent,/not the webpage URL/);
 assert.equal(b.elements.get('auth-code').getAttribute('aria-invalid'),'true');
 b.document.getElementById('auth-code').value='bad';
 await b.elements.get('submit-code').onclick();
 assert.match(b.elements.get('paste-feedback').textContent,/Invalid code\./);
 assert.equal(b.elements.get('paste-instructions').hidden,false);
 b.document.getElementById('auth-code').value='good#abc';
 await b.elements.get('submit-code').onclick();
 assert.equal(b.elements.get('task').dataset.state,'saving');
 assert.equal(b.elements.get('paste-instructions').hidden,true);
});
test('kimi device-hybrid creates device code in browser, unlocks prefilled link, and delegates poll to Go',async()=>{
 const b=browser({
  supported:true,
  dataset:{provider:'kimi',mode:'device-hybrid',apiBase:'/kimi',providerName:'Kimi Code',vendor:'Kimi',destination:'https://auth.kimi.com'},
  reply:(url)=>{
   if(url==='/kimi/session') return {status:'idle',csrf:'km-csrf'};
   if(url==='/kimi/start') return {status:'creating',csrf:'km-csrf',lease:'km-lease'};
   if(url==='https://auth.kimi.com/api/oauth/device_authorization') return {device_code:'dev123',user_code:'KIMI-99',verification_uri_complete:'https://auth.kimi.com/device?code=KIMI-99',interval:5};
   if(url==='/kimi/created') return {status:'waiting',csrf:'km-csrf',user_code:'KIMI-99',auth_url:'https://auth.kimi.com/device?code=KIMI-99',until:new Date(Date.now()-1000).toISOString(),interval:5};
   if(url==='/kimi/status') return {status:'waiting',csrf:'km-csrf',user_code:'KIMI-99',auth_url:'https://auth.kimi.com/device?code=KIMI-99',until:new Date(Date.now()-1000).toISOString(),interval:5};
   if(url==='/kimi/poll') return {status:'saving',csrf:'km-csrf'};
   throw new Error('unexpected '+url);
  }
 });
 await settle();
 await b.elements.get('start').onclick();
 const kimiCall=b.calls.find(c=>c.url==='https://auth.kimi.com/api/oauth/device_authorization');
 assert.ok(kimiCall);
 assert.equal(kimiCall.options.credentials,'omit');
 assert.ok(kimiCall.options.headers['X-Msh-Device-Id']);
 const createdCall=b.calls.find(c=>c.url==='/kimi/created');
 assert.equal(createdCall.data.ID,'dev123');
 assert.equal(createdCall.data.VerificationURL,'https://auth.kimi.com/device?code=KIMI-99');
 assert.ok(createdCall.data.DeviceID);
 assert.equal(b.elements.get('open-signin').getAttribute('aria-disabled'),'false');
 assert.equal(b.elements.get('destination').textContent,'https://auth.kimi.com/device');
 await b.run('tick()');
 assert.equal(b.calls.at(-1).url,'/kimi/poll');
 assert.equal(b.elements.get('task').dataset.state,'saving');
});
