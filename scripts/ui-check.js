'use strict';
const fs=require('fs');
const vm=require('vm');
for(const file of ['public/index.html','public/admin.html','public/verify-email.html','public/reset-password.html']){
  const html=fs.readFileSync(file,'utf8');
  if(!/<meta\s+name=["']viewport["']\s+content=["']width=device-width/i.test(html)) throw new Error(`${file}: viewport mobile manquant`);
  const scripts=[...html.matchAll(/<script>([\s\S]*?)<\/script>/gi)];
  for(const [i,m] of scripts.entries()) new vm.Script(m[1],{filename:`${file}#script${i+1}`});
  console.log(`${file}: ${scripts.length} script(s) valides; viewport mobile présent`);
}
const css=fs.readFileSync('public/admin.html','utf8')+fs.readFileSync('public/index.html','utf8');
if(!/@media\s*\(max-width\s*:\s*\d+px\)/.test(css)) throw new Error('Aucun breakpoint responsive détecté');
new vm.Script(fs.readFileSync('public/i18n.js','utf8'),{filename:'public/i18n.js'});
console.log('Responsive CSS + public/i18n.js: OK');
