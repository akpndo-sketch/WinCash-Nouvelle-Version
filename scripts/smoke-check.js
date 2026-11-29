const fs=require('fs');
const vm=require('vm');
const required=['server.js','sql/schema.sql','public/index.html','public/admin.html','public/i18n.js','services/locales.js','render.yaml'];
for(const f of required){if(!fs.existsSync(f)){console.error('Missing:',f);process.exit(1)}}
const server=fs.readFileSync('server.js','utf8');
const schema=fs.readFileSync('sql/schema.sql','utf8');
const html=fs.readFileSync('public/index.html','utf8');
const admin=fs.readFileSync('public/admin.html','utf8');
const i18n=fs.readFileSync('public/i18n.js','utf8');
const locales=fs.readFileSync('services/locales.js','utf8');
const integrations=fs.readFileSync('services/integrations.js','utf8');
const routes=[
"app.post('/api/register'","app.post('/api/login'","app.post('/api/products'",
"app.post('/api/affiliate-links/:productId'","app.post('/api/orders'",
"app.patch('/api/orders/:id/status'","app.post('/api/affiliate/withdrawals'",
"app.post('/api/groups'","app.post('/api/posts/:id/reactions'",
"app.post('/api/reports'","app.get('/api/admin/overview'",
"app.get('/api/admin/withdrawals'","app.get('/admin'","app.delete('/api/account'"
];
for(const token of routes){if(!server.includes(token)){console.error('Missing route:',token);process.exit(1)}}
for(const table of ['users','shops','products','affiliate_links','orders','commissions','messages','notifications','posts','post_comments','withdrawal_requests','shop_follows','post_reactions','social_groups','group_members','user_blocks','content_reports','advertisements','audit_logs','group_posts','account_tokens','notification_preferences','user_follows','support_tickets','support_messages','platform_settings','media_assets','group_moderators']){
 if(!new RegExp('CREATE TABLE IF NOT EXISTS '+table+'\\b','i').test(schema)){console.error('Missing table:',table);process.exit(1)}
}

const securityChecks=["contentSecurityPolicy:","DATABASE_SSL_REJECT_UNAUTHORIZED", "rejectUnauthorized: process.env.DATABASE_SSL_REJECT_UNAUTHORIZED !== 'false'", "antivirusRequired = production ? process.env.AV_SCAN_REQUIRED !== 'false'", "detectedType","scanObject","AV_SCAN_REQUIRED","frameAncestors:","objectSrc:","sameSite: 'lax'","name: 'wincash.sid'","sec-fetch-site","DELETE FROM user_sessions","/api/admin/media","/api/media/:id","locales.localizePayload","accept-language"];
for(const token of securityChecks){if(!server.includes(token)){console.error('Missing security control:',token);process.exit(1)}}
for(const token of ['HeadBucketCommand','GetObjectCommand','detectMime','checkIntegrations']){if(!integrations.includes(token)){console.error('Missing integration security control:',token);process.exit(1)}}
for(const lang of ['fr','pt','en']){if(!new RegExp('\\b'+lang+':\\{').test(i18n)){console.error('Missing locale:',lang);process.exit(1)}}
if(!locales.includes('Verify your WinCash account')||!locales.includes('Verificação da sua conta WinCash')){console.error('Server email translations are missing');process.exit(1)}
if(!html.includes("Accept-Language")||!admin.includes("Accept-Language")){console.error('Locale request headers are missing');process.exit(1)}
if(!html.includes('/i18n.js')||!admin.includes('/i18n.js')){console.error('Locale script is not loaded on both portals');process.exit(1)}
const phase2Routes=["app.get('/api/events'","app.post('/api/account/verification/email'","app.post('/api/account/verification/phone'","app.post('/api/password/forgot'","app.post('/api/password/reset'","app.post('/api/media/upload-url'","app.post('/api/media/confirm'","app.post('/api/support/tickets'","app.get('/api/admin/settings'","app.get('/api/admin/support/tickets'","app.get('/api/admin/integrations'","app.post('/api/admin/integrations/check'"];
for(const token of phase2Routes){if(!server.includes(token)){console.error('Missing phase-2 route:',token);process.exit(1)}}
for(const integration of ['SMTP_HOST','TWILIO_ACCOUNT_SID','S3_BUCKET']){if(!fs.readFileSync('.env.example','utf8').includes(integration)){console.error('Missing integration config:',integration);process.exit(1)}}

for(const source of [html,admin]){const scripts=[...source.matchAll(/<script>([\s\S]*?)<\/script>/gi)];for(const m of scripts){try{new vm.Script(m[1])}catch(e){console.error('Inline script syntax error:',e.message);process.exit(1)}}}
console.log('WinCash structural audit: OK');
console.log('Core routes checked:',routes.length,'| Phase-2 routes checked:',phase2Routes.length,'| database tables checked: 27 | inline scripts parsed: OK');
