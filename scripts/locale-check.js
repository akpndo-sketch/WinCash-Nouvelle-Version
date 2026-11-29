'use strict';
const assert=require('node:assert/strict');
const fs=require('fs');
const vm=require('vm');
const {localizePayload}=require('../services/locales');
const payload={error:'Connexion requise.',message:'Commande transmise. Le vendeur et l’affilié vont organiser la suite.',user:{full_name:'Jean',preferred_language:'fr'}};
assert.equal(localizePayload(payload,'fr').error,'Connexion requise.');
assert.equal(localizePayload(payload,'pt').error,'É necessário iniciar sessão.');
assert.equal(localizePayload(payload,'en').error,'Sign-in required.');
assert.equal(localizePayload(payload,'pt').user.full_name,'Jean');
assert.equal(localizePayload(payload,'en').message,'Order submitted. The seller and affiliate will coordinate the next steps.');
const context={window:{},document:{addEventListener(){}},console,MutationObserver:function(){},NodeFilter:{SHOW_TEXT:4}};
vm.createContext(context);vm.runInContext(fs.readFileSync('public/i18n.js','utf8'),context);
const dict=context.window.__WINCASH_DICTIONARY__;
assert.ok(dict.fr&&dict.pt&&dict.en,'Les trois dictionnaires client doivent exister.');
const ignored=new Set(['WinCash','Win','Cash','FR','PT','EN']);
for(const file of ['public/index.html','public/admin.html','public/verify-email.html','public/reset-password.html']){
  let html=fs.readFileSync(file,'utf8').replace(/<script[\s\S]*?<\/script>/gi,'').replace(/<style[\s\S]*?<\/style>/gi,'');
  const strings=[...html.matchAll(/>([^<>]+)</g)].map(m=>m[1].replace(/&nbsp;/g,' ').replace(/&amp;/g,'&').replace(/&#39;/g,"'").trim()).filter(x=>x&&/[A-Za-zÀ-ÿ]/.test(x)&&!ignored.has(x));
  const missing=[...new Set(strings.filter(x=>!dict.pt[x]||!dict.en[x]))];
  assert.deepEqual(missing,[],`${file}: textes visibles sans traduction PT/EN: ${missing.join(' | ')}`);
  const script=fs.readFileSync(file,'utf8');
  const tKeys=[...script.matchAll(/T\('((?:\\.|[^'])*)'\)/g)].map(m=>m[1].replace(/\\'/g,"'"));
  const missingT=[...new Set(tKeys.filter(x=>!dict.pt[x]||!dict.en[x]))];
  assert.deepEqual(missingT,[],`${file}: clé T() sans traduction: ${missingT.join(' | ')}`);
}
console.log('Locale server + client checks: FR/PT/EN OK; visible static page strings covered.');
