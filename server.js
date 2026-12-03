'use strict';
const express = require('express');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const integrations = require('./services/integrations');
const locales = require('./services/locales');

const app = express();
const port = Number(process.env.PORT || 3000);
const production = process.env.NODE_ENV === 'production';
// PostgreSQL TLS is verified by default. For private CAs, provide DATABASE_SSL_CA
// as a PEM string; never silently disable certificate validation in production.
const dbIsLocal = !process.env.DATABASE_URL || /(?:localhost|127\.0\.0\.1)(?::|\/)/i.test(process.env.DATABASE_URL);
const dbSslEnabled = process.env.DATABASE_SSL === 'true' || (!dbIsLocal && process.env.DATABASE_SSL !== 'false');
const dbSsl = dbSslEnabled ? {
  rejectUnauthorized: process.env.DATABASE_SSL_REJECT_UNAUTHORIZED !== 'false',
  ...(process.env.DATABASE_SSL_CA ? { ca: process.env.DATABASE_SSL_CA.replace(/\\n/g, '\n') } : {})
} : false;
if (production && dbSslEnabled && dbSsl.rejectUnauthorized === false) {
  throw new Error('La validation du certificat PostgreSQL ne peut pas être désactivée en production.');
}
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: dbSsl });
const q = (sql, params=[]) => pool.query(sql, params);

app.disable('x-powered-by');
app.set('trust proxy', 1);
if (production && !process.env.SESSION_SECRET) throw new Error('SESSION_SECRET doit être défini en production.');
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"], baseUri: ["'self'"], objectSrc: ["'none'"],
      frameAncestors: ["'none'"], formAction: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:', 'blob:', 'https:'],
      mediaSrc: ["'self'", 'data:', 'blob:', 'https:'],
      connectSrc: ["'self'", 'https:'], ...(production ? { upgradeInsecureRequests: [] } : {})
    }
  }, crossOriginEmbedderPolicy: false
}));
app.use(express.json({ limit: '16mb', strict: true }));
app.use(express.urlencoded({ extended: false, limit: '16mb' }));
app.use(rateLimit({ windowMs: 15*60*1000, limit: 300, standardHeaders: true, legacyHeaders: false }));
// Reject cross-origin writes when browsers provide an Origin header. SameSite cookies remain enabled too.
app.use((req,res,next)=>{
  if (req.path.startsWith('/api/')) res.set('Cache-Control','no-store');
  if (!['GET','HEAD','OPTIONS'].includes(req.method)) {
    const originHeader=req.get('origin');
    if (originHeader) {
      try { const origin=new URL(originHeader); if (!['http:','https:'].includes(origin.protocol) || origin.host!==req.get('host')) return res.status(403).json({error:'Origine non autorisée.'}); }
      catch { return res.status(403).json({error:'Origine non autorisée.'}); }
    }
    if (req.get('sec-fetch-site')==='cross-site') return res.status(403).json({error:'Requête intersite refusée.'});
  }
  next();
});
app.use(session({
  store: new PgSession({ pool, tableName: 'user_sessions', createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET || 'local-development-secret-change-me',
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: production, maxAge: 7*24*60*60*1000, path: '/' }, name: 'wincash.sid'
}));
app.use((req,res,next)=>{
  const lang=String(req.get('accept-language')||'fr').toLowerCase().split(/[;,]/)[0].split('-')[0];
  const selected=['fr','pt','en'].includes(lang)?lang:'fr';
  const originalJson=res.json.bind(res);
  res.json=(payload)=>originalJson(locales.localizePayload(payload,selected));
  next();
});
app.use(express.static(path.join(__dirname, 'public')));

const safeUser = u => ({ id:u.id, email:u.email, phone:u.phone, full_name:u.full_name, avatar_url:u.avatar_url,
  bio:u.bio, roles:u.roles, preferred_language:u.preferred_language, country_code:u.country_code, is_admin:u.is_admin });
const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);
const authLimiter=rateLimit({windowMs:15*60*1000,limit:10,standardHeaders:true,legacyHeaders:false,message:{error:'Trop de tentatives. Réessayez dans 15 minutes.'}});
const verificationLimiter=rateLimit({windowMs:60*60*1000,limit:4,standardHeaders:true,legacyHeaders:false,message:{error:'Trop de demandes de vérification. Réessayez plus tard.'}});
const auth = asyncRoute(async (req,res,next) => { if(!req.session.userId) return res.status(401).json({error:'Connexion requise.'}); const u=await q('SELECT id FROM users WHERE id=$1 AND is_active=TRUE AND deleted_at IS NULL',[req.session.userId]); if(!u.rowCount){req.session.destroy(()=>{}); return res.status(401).json({error:'Session expirée ou compte désactivé.'});} next(); });
const admin = asyncRoute(async (req,res,next) => {
  if (!req.session.userId) return res.status(401).json({error:'Connexion administrateur requise.'});
  const { rows } = await q('SELECT is_admin FROM users WHERE id=$1 AND is_active=TRUE AND deleted_at IS NULL',[req.session.userId]);
  if (!rows[0]?.is_admin) return res.status(403).json({error:'Accès réservé à l’administration.'});
  next();
});
const hasRole = role => asyncRoute(async (req,res,next) => {
  const { rows } = await q('SELECT roles FROM users WHERE id=$1 AND is_active=TRUE AND deleted_at IS NULL',[req.session.userId]);
  if (!rows[0]?.roles?.includes(role)) return res.status(403).json({error:'Fonction non activée sur ce compte.'});
  next();
});
function slugify(s){ return String(s).toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,48) || 'boutique'; }
function makeCode(){ return crypto.randomBytes(7).toString('hex'); }
function validMediaRef(value){if(typeof value!=='string'||value.length>2_000_000)return false;if(/^data:(image\/(jpeg|png|webp)|video\/(mp4|webm)|application\/pdf);base64,/.test(value))return true;try{const u=new URL(value);return u.protocol==='https:'&&!u.username&&!u.password&&!['localhost','127.0.0.1','::1'].includes(u.hostname.toLowerCase());}catch{return false;}}
function validImageList(images){if(!Array.isArray(images)||images.length>8)return false;return images.every(x=>typeof x==='string'&&x.length<=2_000_000&&(/^data:image\/(jpeg|png|webp);base64,/.test(x)||validMediaRef(x)));}

const liveClients = new Map();
function pushEvent(userId,event,data){ for(const res of liveClients.get(String(userId))||[]) res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`); }
async function notify(userId,title,body=''){
  if(!userId)return;try{const {rows}=await q('INSERT INTO notifications(user_id,title,body) VALUES($1,$2,$3) RETURNING *',[userId,title,body]);pushEvent(userId,'notification',rows[0]);const prefs=await q('SELECT p.email,p.sms,u.email AS address,u.phone,u.preferred_language FROM users u LEFT JOIN notification_preferences p ON p.user_id=u.id WHERE u.id=$1',[userId]);const x=prefs.rows[0];if(x?.email&&x.address)integrations.sendEmail({to:x.address,subject:locales.translate(title,x.preferred_language),text:locales.translate(body,x.preferred_language)}).catch(e=>console.error('Email notification failed:',e.message));if(x?.sms&&x.phone)integrations.sendSms({to:x.phone,body:`${locales.translate(title,x.preferred_language)}: ${locales.translate(body,x.preferred_language)}`.slice(0,1500)}).catch(e=>console.error('SMS notification failed:',e.message));}catch(e){console.error('Notification delivery failed:',e.message);}
}

app.get('/health', (req,res)=>res.json({ok:true,service:'WinCash',version:'2.2.0'}));
app.get('/api/referral-context',asyncRoute(async(req,res)=>{
  const code=String(req.session.referralCode||''); if(!code) return res.json({affiliate:null});
  const {rows}=await q(`SELECT u.id,u.full_name,u.phone,u.avatar_url,p.title AS product_title FROM affiliate_links l JOIN users u ON u.id=l.affiliate_id JOIN products p ON p.id=l.product_id WHERE l.code=$1 AND u.is_active=TRUE AND u.deleted_at IS NULL AND p.is_active=TRUE`,[code]);
  if(!rows[0]) { delete req.session.referralCode; return res.json({affiliate:null}); }
  const a=rows[0]; res.json({affiliate:{id:a.id,full_name:a.full_name,phone:a.phone,avatar_url:a.avatar_url,product_title:a.product_title}});
}));
app.get('/api/me', auth, asyncRoute(async(req,res)=>{
  const {rows}=await q('SELECT * FROM users WHERE id=$1 AND is_active=TRUE AND deleted_at IS NULL',[req.session.userId]);
  if(!rows[0]) return res.status(401).json({error:'Session invalide.'});
  res.json({user:safeUser(rows[0])});
}));

app.post('/api/register', authLimiter, asyncRoute(async(req,res)=>{
  const {email,phone,password,full_name,preferred_language='fr',country_code}=req.body||{};
  if(!password || Buffer.byteLength(String(password),'utf8')<8 || Buffer.byteLength(String(password),'utf8')>72 || !full_name || (!email && !phone))
    return res.status(400).json({error:'Nom, e-mail ou téléphone et mot de passe de 8 caractères minimum requis.'});
  const normalizedEmail=email ? String(email).trim().toLowerCase() : null;
  const normalizedPhone=phone ? String(phone).replace(/\s+/g,'') : null;
  if (normalizedEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) return res.status(400).json({error:'Adresse e-mail invalide.'});
  if (normalizedPhone && !/^\+?[0-9]{7,15}$/.test(normalizedPhone)) return res.status(400).json({error:'Numéro de téléphone invalide.'});
  if (!['fr','pt','en'].includes(preferred_language)) return res.status(400).json({error:'Langue non prise en charge.'});
  const hash=await bcrypt.hash(String(password),12);
  const {rows}=await q(`INSERT INTO users(email,phone,password_hash,full_name,roles,preferred_language,country_code)
    VALUES($1,$2,$3,$4,ARRAY['customer']::TEXT[],$5,$6) RETURNING *`,
    [normalizedEmail,normalizedPhone,hash,String(full_name).trim(),preferred_language,country_code||null]);
  await new Promise((resolve,reject)=>req.session.regenerate(err=>err?reject(err):resolve()));
  req.session.userId=rows[0].id;
  res.status(201).json({user:safeUser(rows[0])});
}));
app.post('/api/login', authLimiter, asyncRoute(async(req,res)=>{
  const {identifier,password}=req.body||{};
  const {rows}=await q(`SELECT * FROM users WHERE (lower(email)=lower($1) OR phone=$1)
    AND is_active=TRUE AND deleted_at IS NULL`,[String(identifier||'')]);
  if(!rows[0] || !await bcrypt.compare(String(password||''),rows[0].password_hash))
    return res.status(401).json({error:'Identifiants incorrects.'});
  req.session.regenerate(err=>{
    if(err) return res.status(500).json({error:'Erreur de session.'});
    req.session.userId=rows[0].id;
    q('UPDATE users SET last_login_at=NOW() WHERE id=$1',[rows[0].id]).catch(()=>{});
    res.json({user:safeUser(rows[0])});
  });
}));
app.post('/api/logout',(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.patch('/api/profile',auth,asyncRoute(async(req,res)=>{
  const {full_name,bio,avatar_url,preferred_language,country_code,phone}=req.body||{};
  if(avatar_url && !validMediaRef(avatar_url)) return res.status(400).json({error:'Image invalide ou trop volumineuse.'});
  if(full_name!==undefined&&(!String(full_name).trim()||String(full_name).length>120)||bio!==undefined&&String(bio).length>1000||preferred_language!==undefined&&!['fr','pt','en'].includes(preferred_language)||phone!==undefined&&phone!==null&&!/^\+?[0-9 ()-]{7,20}$/.test(String(phone))||country_code!==undefined&&country_code!==null&&!/^[A-Z]{2}$/.test(String(country_code))) return res.status(400).json({error:'Informations de profil invalides.'});
  const {rows}=await q(`UPDATE users SET full_name=COALESCE($2,full_name),bio=COALESCE($3,bio),
    avatar_url=COALESCE($4,avatar_url),preferred_language=COALESCE($5,preferred_language),
    country_code=COALESCE($6,country_code),phone=COALESCE($7,phone) WHERE id=$1 RETURNING *`,
    [req.session.userId,full_name,bio,avatar_url,preferred_language,country_code,phone]);
  res.json({user:safeUser(rows[0])});
}));
app.post('/api/roles/:role',auth,asyncRoute(async(req,res)=>{
  const allowed=['seller','affiliate'];
  if(!allowed.includes(req.params.role)) return res.status(400).json({error:'Rôle non autorisé.'});
  const {rows}=await q(`UPDATE users SET roles=(SELECT ARRAY(SELECT DISTINCT unnest(roles || ARRAY[$2]::TEXT[])))
    WHERE id=$1 RETURNING *`,[req.session.userId,req.params.role]);
  res.json({user:safeUser(rows[0])});
}));
app.delete('/api/account',auth,asyncRoute(async(req,res)=>{
  const {password}=req.body||{};
  const {rows}=await q('SELECT * FROM users WHERE id=$1',[req.session.userId]);
  if(!rows[0] || !await bcrypt.compare(String(password||''),rows[0].password_hash))
    return res.status(403).json({error:'Mot de passe incorrect : confirmation nécessaire.'});
  const id=req.session.userId;
  const pending=await q(`SELECT
    EXISTS(SELECT 1 FROM orders WHERE status IN ('pending','accepted','ready') AND (seller_id=$1 OR affiliate_id=$1 OR customer_id=$1)) AS has_orders,
    EXISTS(SELECT 1 FROM commissions WHERE affiliate_id=$1 AND status IN ('pending','available')) AS has_commissions,
    EXISTS(SELECT 1 FROM withdrawal_requests WHERE affiliate_id=$1 AND status IN ('pending','approved')) AS has_withdrawals`,[id]);
  if(pending.rows[0].has_orders || pending.rows[0].has_commissions || pending.rows[0].has_withdrawals)
    return res.status(409).json({error:'Suppression impossible pour le moment : terminez les commandes en cours et réglez les commissions ou retraits en attente.'});
  await q(`UPDATE users SET is_active=FALSE,deleted_at=NOW(),email=NULL,phone=NULL,
    full_name='Compte supprimé',avatar_url=NULL,bio='',roles=ARRAY['customer']::TEXT[] WHERE id=$1`,[id]);
  req.session.destroy(()=>res.json({ok:true}));
}));

app.get('/api/shops',asyncRoute(async(req,res)=>{
  const {rows}=await q(`SELECT s.*,u.full_name AS owner_name FROM shops s JOIN users u ON u.id=s.owner_id WHERE s.is_active=TRUE AND u.is_active=TRUE AND u.deleted_at IS NULL
    ORDER BY s.created_at DESC LIMIT 200`);
  res.json({shops:rows});
}));
app.post('/api/shops',auth,hasRole('seller'),asyncRoute(async(req,res)=>{
  const {name,description='',avatar_url,country_code,currency='AOA'}=req.body||{};
  if(!name) return res.status(400).json({error:'Nom de boutique requis.'});
  if(avatar_url && !validMediaRef(avatar_url))
    return res.status(400).json({error:'Photo de boutique invalide.'});
  const slug=slugify(name)+'-'+makeCode().slice(0,5);
  const {rows}=await q(`INSERT INTO shops(owner_id,name,slug,description,avatar_url,country_code,currency)
    VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
    [req.session.userId,name,slug,description,avatar_url||null,country_code||null,currency]);
  res.status(201).json({shop:rows[0]});
}));
app.get('/api/products',asyncRoute(async(req,res)=>{
  const search=`%${String(req.query.q||'').slice(0,80)}%`;
  const {rows}=await q(`SELECT p.*,s.name AS shop_name,s.slug AS shop_slug,s.avatar_url AS shop_avatar,
    u.full_name AS seller_name FROM products p JOIN shops s ON s.id=p.shop_id
    JOIN users u ON u.id=p.owner_id WHERE p.is_active=TRUE AND s.is_active=TRUE AND u.is_active=TRUE AND u.deleted_at IS NULL
    AND (p.title ILIKE $1 OR p.description ILIKE $1 OR s.name ILIKE $1)
    ORDER BY p.created_at DESC LIMIT 200`,[search]);
  res.json({products:rows});
}));
app.post('/api/products',auth,hasRole('seller'),asyncRoute(async(req,res)=>{
  const {shop_id,title,description='',price,stock=0,commission_percent,delivery_fee=0,currency='AOA',images=[]}=req.body||{};
  if(!shop_id||!title||String(title).trim().length>160||!Number.isFinite(Number(price))||Number(price)<=0||
    !Number.isFinite(Number(commission_percent))||Number(commission_percent)<=0||Number(commission_percent)>100||
    !Number.isFinite(Number(delivery_fee))||Number(delivery_fee)<0||
    !Number.isInteger(Number(stock))||Number(stock)<0||!validImageList(images))
    return res.status(400).json({error:'Vérifiez les champs, la commission obligatoire (> 0 et jusqu’à 100), le stock et les 8 photos maximum.'});
  const own=await q('SELECT id FROM shops WHERE id=$1 AND owner_id=$2',[shop_id,req.session.userId]);
  if(!own.rowCount) return res.status(403).json({error:'Cette boutique ne vous appartient pas.'});
  const {rows}=await q(`INSERT INTO products(shop_id,owner_id,title,description,price,stock,stock_mode,commission_percent,delivery_fee,currency,images)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING *`,
    [shop_id,req.session.userId,title,description,price,stock,Number(stock)>0?'tracked':'on_demand',commission_percent,delivery_fee,currency,JSON.stringify(images)]);
  res.status(201).json({product:rows[0]});
}));
app.post('/api/affiliate-links/:productId',auth,hasRole('affiliate'),asyncRoute(async(req,res)=>{
  const p=await q('SELECT id FROM products WHERE id=$1 AND is_active=TRUE',[req.params.productId]);
  if(!p.rowCount) return res.status(404).json({error:'Produit introuvable.'});
  const {rows}=await q(`INSERT INTO affiliate_links(product_id,affiliate_id,code)
    VALUES($1,$2,$3) ON CONFLICT(product_id,affiliate_id) DO UPDATE SET code=affiliate_links.code RETURNING *`,
    [req.params.productId,req.session.userId,makeCode()]);
  res.json({code:rows[0].code,url:`${req.protocol}://${req.get('host')}/p/${req.params.productId}?ref=${rows[0].code}`});
}));
app.get('/p/:id',asyncRoute(async(req,res)=>{
  const {rows}=await q(`SELECT p.*,s.name AS shop_name,u.full_name AS seller_name FROM products p
    JOIN shops s ON s.id=p.shop_id JOIN users u ON u.id=p.owner_id WHERE p.id=$1 AND p.is_active=TRUE AND s.is_active=TRUE AND u.is_active=TRUE`,[req.params.id]);
  if(!rows[0]) return res.status(404).send('Produit introuvable');
  const ref=String(req.query.ref||''); let affiliate=null;
  if(ref){ const a=await q(`SELECT u.id,u.full_name,u.phone,u.avatar_url FROM affiliate_links l JOIN users u ON u.id=l.affiliate_id
    WHERE l.code=$1 AND l.product_id=$2 AND u.is_active=TRUE AND 'affiliate'=ANY(u.roles)`,[ref,req.params.id]);
    if(a.rows[0]) { affiliate=a.rows[0]; req.session.referralCode=ref; }
  }
  const p=rows[0], escHtml=v=>String(v||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  let html=fs.readFileSync(path.join(__dirname,'public','index.html'),'utf8');
  const title=escHtml(p.title+' — '+p.shop_name+' | WinCash');
  const desc=escHtml((p.description||'Découvrez ce produit sur WinCash.')+(affiliate?' Vendu par '+affiliate.full_name+'. Contact : '+(affiliate.phone||'via WinCash')+'.':''));
  const image=(p.images||[])[0]||'';
  const tags=`<meta name="description" content="${desc}"><meta property="og:type" content="product"><meta property="og:title" content="${title}"><meta property="og:description" content="${desc}">${image?`<meta property="og:image" content="${escHtml(image)}">`:''}`;
  html=html.replace('<title>WinCash — Commerce social</title>',`<title>${title}</title>${tags}`);
  res.send(html);
}));
app.post('/api/orders',asyncRoute(async(req,res)=>{
  const {product_id,quantity=1,customer_name,customer_phone,delivery_method='agreement'}=req.body||{};
  if(!product_id||!Number.isInteger(Number(quantity))||Number(quantity)<1||!customer_name||!customer_phone)
    return res.status(400).json({error:'Produit, quantité, nom et téléphone requis.'});
  const client=await pool.connect();
  try{
    await client.query('BEGIN');
    const p=await client.query('SELECT * FROM products WHERE id=$1 AND is_active=TRUE FOR UPDATE',[product_id]);
    if(!p.rowCount) throw new Error('Produit indisponible.');
    const product=p.rows[0], qty=Number(quantity);
    if(product.stock_mode==='tracked' && product.stock<qty) throw new Error('Stock insuffisant.');
    let affiliateId=null;
    const ref=req.session.referralCode || req.body.referral_code || '';
    if(ref){
      const a=await client.query(`SELECT al.affiliate_id FROM affiliate_links al JOIN users u ON u.id=al.affiliate_id
        WHERE al.code=$1 AND al.product_id=$2 AND u.is_active=TRUE AND u.deleted_at IS NULL
        AND 'affiliate'=ANY(u.roles) AND al.affiliate_id<>$3`,[ref,product_id,product.owner_id]);
      if(a.rows[0]) affiliateId=a.rows[0].affiliate_id;
    }
    const commission=affiliateId ? Number(product.price)*qty*Number(product.commission_percent)/100 : 0;
    const total=Number(product.price)*qty+Number(product.delivery_fee);
    const o=await client.query(`INSERT INTO orders(product_id,shop_id,seller_id,affiliate_id,customer_id,customer_name,customer_phone,
      quantity,unit_price,commission_amount,delivery_fee,total_amount,currency,delivery_method)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING *`,
      [product.id,product.shop_id,product.owner_id,affiliateId,req.session.userId||null,customer_name,customer_phone,
       qty,product.price,commission,product.delivery_fee,total,product.currency,['agreement','seller_delivery','affiliate_delivery','pickup'].includes(delivery_method)?delivery_method:'agreement']);
    if(affiliateId) await client.query('INSERT INTO commissions(order_id,affiliate_id,amount) VALUES($1,$2,$3)',[o.rows[0].id,affiliateId,commission]);
    if(product.stock_mode==='tracked') await client.query('UPDATE products SET stock=stock-$1 WHERE id=$2',[qty,product.id]);
    await client.query('COMMIT');
    if (req.session.referralCode) delete req.session.referralCode;
    await notify(product.owner_id,'Nouvelle commande',`Commande #${o.rows[0].id}`);
    if(affiliateId) await notify(affiliateId,'Commande reçue',`Votre commande #${o.rows[0].id} est enregistrée.`);
    res.status(201).json({order:o.rows[0],message:'Commande transmise. Le vendeur et l’affilié vont organiser la suite.'});
  }catch(e){await client.query('ROLLBACK');res.status(e.message==='Stock insuffisant.'?409:400).json({error:e.message});}
  finally{client.release();}
}));
app.get('/api/my/orders',auth,asyncRoute(async(req,res)=>{
  const {rows}=await q(`SELECT o.*,p.title,au.full_name AS affiliate_name,au.phone AS affiliate_phone FROM orders o JOIN products p ON p.id=o.product_id
    LEFT JOIN users au ON au.id=o.affiliate_id WHERE o.seller_id=$1 OR o.affiliate_id=$1 OR o.customer_id=$1 ORDER BY o.created_at DESC LIMIT 200`,[req.session.userId]);
  res.json({orders:rows});
}));
app.patch('/api/orders/:id/status',auth,asyncRoute(async(req,res)=>{
  const {status}=req.body||{};
  if(!['accepted','ready','delivered','cancelled'].includes(status)) return res.status(400).json({error:'Statut invalide.'});
  const client=await pool.connect();
  try {
    await client.query('BEGIN');
    const found=await client.query('SELECT * FROM orders WHERE id=$1 FOR UPDATE',[req.params.id]);
    const order=found.rows[0];
    if(!order || Number(order.seller_id)!==Number(req.session.userId)) { await client.query('ROLLBACK'); return res.status(404).json({error:'Commande introuvable ou accès refusé.'}); }
    const allowed={pending:['accepted','cancelled'],accepted:['ready','cancelled'],ready:['delivered','cancelled']};
    if(!(allowed[order.status]||[]).includes(status)) { await client.query('ROLLBACK'); return res.status(409).json({error:`Transition impossible : ${order.status} vers ${status}.`}); }
    const updated=await client.query('UPDATE orders SET status=$2,updated_at=NOW() WHERE id=$1 RETURNING *',[order.id,status]);
    if(status==='delivered') await client.query("UPDATE commissions SET status='available' WHERE order_id=$1 AND status='pending'",[order.id]);
    if(status==='cancelled') {
      await client.query("UPDATE commissions SET status='cancelled' WHERE order_id=$1 AND status IN ('pending','available')",[order.id]);
      await client.query("UPDATE products SET stock=stock+$1 WHERE id=$2 AND stock_mode='tracked'",[order.quantity,order.product_id]);
    }
    await client.query('COMMIT');
    if(order.affiliate_id) await notify(order.affiliate_id,'Mise à jour de commande',`Commande #${order.id} : ${status}`);
    if(order.customer_id) await notify(order.customer_id,'Mise à jour de commande',`Commande #${order.id} : ${status}`);
    res.json({order:updated.rows[0]});
  } catch(e) { await client.query('ROLLBACK'); throw e; } finally { client.release(); }
}));
app.get('/api/affiliate/summary',auth,hasRole('affiliate'),asyncRoute(async(req,res)=>{
  const {rows}=await q(`SELECT COALESCE(SUM(c.amount) FILTER(WHERE c.status='pending'),0) AS pending,
    GREATEST(COALESCE(SUM(c.amount) FILTER(WHERE c.status='available'),0)-COALESCE((SELECT SUM(w.amount) FROM withdrawal_requests w WHERE w.affiliate_id=$1 AND w.status IN ('pending','approved','paid')),0),0) AS available,
    COALESCE(SUM(c.amount) FILTER(WHERE c.status='paid'),0)+COALESCE((SELECT SUM(w.amount) FROM withdrawal_requests w WHERE w.affiliate_id=$1 AND w.status='paid'),0) AS paid
    FROM commissions c WHERE c.affiliate_id=$1`,[req.session.userId]);
  res.json({summary:rows[0]});
}));
app.get('/api/affiliate/commissions',auth,hasRole('affiliate'),asyncRoute(async(req,res)=>{
  const {rows}=await q(`SELECT c.*,o.product_id,o.quantity,o.status AS order_status,o.created_at AS order_date,p.title FROM commissions c JOIN orders o ON o.id=c.order_id JOIN products p ON p.id=o.product_id WHERE c.affiliate_id=$1 ORDER BY c.created_at DESC LIMIT 200`,[req.session.userId]); res.json({commissions:rows});
}));
app.get('/api/messages/:otherId',auth,asyncRoute(async(req,res)=>{
  const blocked=await q('SELECT 1 FROM user_blocks WHERE (blocker_id=$1 AND blocked_id=$2) OR (blocker_id=$2 AND blocked_id=$1)',[req.session.userId,req.params.otherId]); if(blocked.rowCount) return res.status(403).json({error:'Cette conversation est bloquée.'});
  const {rows}=await q(`SELECT m.*,u.full_name AS sender_name,u.avatar_url AS sender_avatar FROM messages m
    JOIN users u ON u.id=m.sender_id WHERE (sender_id=$1 AND recipient_id=$2) OR (sender_id=$2 AND recipient_id=$1)
    ORDER BY m.created_at ASC LIMIT 200`,[req.session.userId,req.params.otherId]);
  await q('UPDATE messages SET read_at=NOW() WHERE sender_id=$1 AND recipient_id=$2 AND read_at IS NULL',[req.params.otherId,req.session.userId]);
  res.json({messages:rows});
}));
app.post('/api/messages',auth,asyncRoute(async(req,res)=>{
  const {recipient_id,body='',attachment_url,attachment_name}=req.body||{};
  const messageBody=String(body||'');
  if(!recipient_id || Number(recipient_id)===Number(req.session.userId) || (!messageBody.trim()&&!attachment_url) || messageBody.length>5000 ||
    (attachment_url && !validMediaRef(attachment_url)) || (attachment_name && String(attachment_name).length>200))
    return res.status(400).json({error:'Message ou pièce jointe invalide.'});
  const target=await q(`SELECT id FROM users WHERE id=$1 AND is_active=TRUE AND deleted_at IS NULL
    AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_id=$2 AND b.blocked_id=$1) OR (b.blocker_id=$1 AND b.blocked_id=$2))`,[recipient_id,req.session.userId]);
  if(!target.rowCount) return res.status(404).json({error:'Destinataire introuvable ou conversation bloquée.'});
  const {rows}=await q(`INSERT INTO messages(sender_id,recipient_id,body,attachment_url,attachment_name)
    VALUES($1,$2,$3,$4,$5) RETURNING *`,[req.session.userId,recipient_id,messageBody.trim(),attachment_url||null,attachment_name||null]);
  await notify(recipient_id,'Nouveau message','Vous avez reçu un nouveau message.');
  pushEvent(recipient_id,'message',rows[0]); pushEvent(req.session.userId,'message',rows[0]); res.status(201).json({message:rows[0]});
}));
app.get('/api/conversations',auth,asyncRoute(async(req,res)=>{
  const {rows}=await q(`SELECT u.id,u.full_name,u.avatar_url,MAX(m.created_at) AS last_message_at,
    (SELECT body FROM messages mx WHERE ((mx.sender_id=$1 AND mx.recipient_id=u.id) OR (mx.sender_id=u.id AND mx.recipient_id=$1)) ORDER BY mx.created_at DESC LIMIT 1) AS last_message,
    (SELECT COUNT(*)::int FROM messages mu WHERE mu.sender_id=u.id AND mu.recipient_id=$1 AND mu.read_at IS NULL) AS unread_count
    FROM messages m JOIN users u ON u.id=CASE WHEN m.sender_id=$1 THEN m.recipient_id ELSE m.sender_id END
    WHERE (m.sender_id=$1 OR m.recipient_id=$1) AND u.is_active=TRUE AND u.deleted_at IS NULL
    AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_id=$1 AND b.blocked_id=u.id) OR (b.blocker_id=u.id AND b.blocked_id=$1))
    GROUP BY u.id ORDER BY last_message_at DESC LIMIT 100`,[req.session.userId]);
  res.json({conversations:rows});
}));
app.delete('/api/messages/:id',auth,asyncRoute(async(req,res)=>{
  const {rowCount}=await q('DELETE FROM messages WHERE id=$1 AND sender_id=$2',[req.params.id,req.session.userId]);
  if(!rowCount) return res.status(404).json({error:'Message introuvable ou suppression non autorisée.'});
  res.json({ok:true});
}));
app.get('/api/notifications',auth,asyncRoute(async(req,res)=>{
  const {rows}=await q('SELECT * FROM notifications WHERE user_id=$1 ORDER BY created_at DESC LIMIT 100',[req.session.userId]);
  res.json({notifications:rows});
}));
app.patch('/api/notifications/:id/read',auth,asyncRoute(async(req,res)=>{
  await q('UPDATE notifications SET is_read=TRUE WHERE id=$1 AND user_id=$2',[req.params.id,req.session.userId]);
  res.json({ok:true});
}));
app.get('/api/posts',asyncRoute(async(req,res)=>{
  const {rows}=await q(`SELECT p.*,u.full_name,u.avatar_url,(SELECT COUNT(*)::int FROM post_reactions r WHERE r.post_id=p.id) AS reaction_count,(SELECT COUNT(*)::int FROM post_comments c WHERE c.post_id=p.id) AS comment_count FROM posts p JOIN users u ON u.id=p.author_id
    ORDER BY p.created_at DESC LIMIT 100`);
  res.json({posts:rows});
}));
app.post('/api/posts',auth,asyncRoute(async(req,res)=>{
  const {body='',media_url}=req.body||{};
  const postBody=String(body||'');
  if(!postBody.trim()&&!media_url) return res.status(400).json({error:'Publication vide.'});
  if(media_url && !validMediaRef(media_url))
    return res.status(400).json({error:'Image invalide.'});
  const {rows}=await q('INSERT INTO posts(author_id,body,media_url) VALUES($1,$2,$3) RETURNING *',[req.session.userId,postBody.trim(),media_url||null]);
  res.status(201).json({post:rows[0]});
}));
app.get('/api/posts/:id/comments',asyncRoute(async(req,res)=>{
  const {rows}=await q(`SELECT c.*,u.full_name,u.avatar_url FROM post_comments c JOIN users u ON u.id=c.author_id
    WHERE c.post_id=$1 AND u.is_active=TRUE AND u.deleted_at IS NULL ORDER BY c.created_at ASC LIMIT 200`,[req.params.id]);
  res.json({comments:rows});
}));
app.post('/api/posts/:id/comments',auth,asyncRoute(async(req,res)=>{
  const body=String(req.body.body||'').trim();
  if(!body||body.length>2000) return res.status(400).json({error:'Commentaire invalide.'});
  const {rows}=await q('INSERT INTO post_comments(post_id,author_id,body) VALUES($1,$2,$3) RETURNING *',[req.params.id,req.session.userId,body]);
  res.status(201).json({comment:rows[0]});
}));
app.get('/api/members',auth,asyncRoute(async(req,res)=>{
  const term=`%${String(req.query.q||'').slice(0,60)}%`;
  const {rows}=await q(`SELECT id,full_name,avatar_url,bio FROM users WHERE is_active=TRUE AND deleted_at IS NULL
    AND id<>$1 AND full_name ILIKE $2 ORDER BY full_name LIMIT 50`,[req.session.userId,term]);
  res.json({members:rows});
}));

// Withdrawals: only commissions already unlocked by confirmed delivery can be requested.
app.post('/api/affiliate/withdrawals',auth,hasRole('affiliate'),asyncRoute(async(req,res)=>{
  const amount=Number(req.body.amount), method=String(req.body.payout_method||'').trim(), details=String(req.body.payout_details||'').trim();
  if(!Number.isFinite(amount)||amount<=0||amount>100000000||!method||method.length>40||!details||details.length>500)
    return res.status(400).json({error:'Montant et informations de paiement valides requis.'});
  const client=await pool.connect();
  try {
    await client.query('BEGIN');
    // Serialize withdrawal requests for this affiliate to prevent concurrent overspending.
    await client.query('SELECT id FROM users WHERE id=$1 FOR UPDATE',[req.session.userId]);
    const earned=await client.query("SELECT COALESCE(SUM(amount),0) AS total FROM commissions WHERE affiliate_id=$1 AND status='available'",[req.session.userId]);
    const reserved=await client.query("SELECT COALESCE(SUM(amount),0) AS total FROM withdrawal_requests WHERE affiliate_id=$1 AND status IN ('pending','approved','paid')",[req.session.userId]);
    if(Number(earned.rows[0].total)-Number(reserved.rows[0].total)<amount) { await client.query('ROLLBACK'); return res.status(409).json({error:'Solde disponible insuffisant.'}); }
    const r=await client.query('INSERT INTO withdrawal_requests(affiliate_id,amount,payout_method,payout_details) VALUES($1,$2,$3,$4) RETURNING *',[req.session.userId,amount,method,details]);
    await client.query('COMMIT');
    res.status(201).json({withdrawal:r.rows[0]});
  } catch(e) { await client.query('ROLLBACK'); throw e; } finally { client.release(); }
}));
app.get('/api/affiliate/withdrawals',auth,hasRole('affiliate'),asyncRoute(async(req,res)=>{
  const {rows}=await q('SELECT * FROM withdrawal_requests WHERE affiliate_id=$1 ORDER BY created_at DESC LIMIT 100',[req.session.userId]); res.json({withdrawals:rows});
}));
app.post('/api/shops/:id/follow',auth,asyncRoute(async(req,res)=>{
  const shop=await q('SELECT id FROM shops WHERE id=$1',[req.params.id]); if(!shop.rowCount) return res.status(404).json({error:'Boutique introuvable.'});
  await q('INSERT INTO shop_follows(user_id,shop_id) VALUES($1,$2) ON CONFLICT DO NOTHING',[req.session.userId,req.params.id]); res.json({following:true});
}));
app.delete('/api/shops/:id/follow',auth,asyncRoute(async(req,res)=>{ await q('DELETE FROM shop_follows WHERE user_id=$1 AND shop_id=$2',[req.session.userId,req.params.id]); res.json({following:false}); }));
app.post('/api/posts/:id/reactions',auth,asyncRoute(async(req,res)=>{
  const reaction=['like','love','support'].includes(req.body.reaction)?req.body.reaction:'like';
  const post=await q('SELECT id FROM posts WHERE id=$1',[req.params.id]); if(!post.rowCount) return res.status(404).json({error:'Publication introuvable.'});
  await q('INSERT INTO post_reactions(post_id,user_id,reaction) VALUES($1,$2,$3) ON CONFLICT(post_id,user_id) DO UPDATE SET reaction=EXCLUDED.reaction',[req.params.id,req.session.userId,reaction]); res.json({ok:true,reaction});
}));
app.delete('/api/posts/:id/reactions',auth,asyncRoute(async(req,res)=>{ await q('DELETE FROM post_reactions WHERE post_id=$1 AND user_id=$2',[req.params.id,req.session.userId]); res.json({ok:true}); }));
app.get('/api/groups',auth,asyncRoute(async(req,res)=>{
  const {rows}=await q(`SELECT g.*,u.full_name AS owner_name,(SELECT COUNT(*)::int FROM group_members gm WHERE gm.group_id=g.id AND gm.status='active') AS member_count
    FROM social_groups g JOIN users u ON u.id=g.owner_id WHERE g.visibility='public' OR g.owner_id=$1 OR EXISTS(SELECT 1 FROM group_members gm WHERE gm.group_id=g.id AND gm.user_id=$1 AND gm.status='active') ORDER BY g.created_at DESC LIMIT 100`,[req.session.userId]); res.json({groups:rows});
}));
app.post('/api/groups',auth,asyncRoute(async(req,res)=>{
  const name=String(req.body.name||'').trim(), description=String(req.body.description||'').trim(), visibility=req.body.visibility==='private'?'private':'public';
  if(name.length<3||name.length>100||description.length>1000) return res.status(400).json({error:'Nom de groupe (3 à 100 caractères) requis.'});
  const client=await pool.connect(); try { await client.query('BEGIN'); const g=await client.query('INSERT INTO social_groups(owner_id,name,description,visibility) VALUES($1,$2,$3,$4) RETURNING *',[req.session.userId,name,description,visibility]); await client.query("INSERT INTO group_members(group_id,user_id,status) VALUES($1,$2,'active')",[g.rows[0].id,req.session.userId]); await client.query('COMMIT'); res.status(201).json({group:g.rows[0]}); } catch(e){await client.query('ROLLBACK');throw e;} finally{client.release();}
}));
app.post('/api/groups/:id/join',auth,asyncRoute(async(req,res)=>{
  const g=await q('SELECT visibility FROM social_groups WHERE id=$1',[req.params.id]); if(!g.rowCount) return res.status(404).json({error:'Groupe introuvable.'});
  const status=g.rows[0].visibility==='public'?'active':'pending'; await q('INSERT INTO group_members(group_id,user_id,status) VALUES($1,$2,$3) ON CONFLICT(group_id,user_id) DO NOTHING',[req.params.id,req.session.userId,status]); res.json({status});
}));
app.patch('/api/groups/:id/members/:userId',auth,asyncRoute(async(req,res)=>{
  const {status}=req.body||{}; if(!['active','blocked'].includes(status)) return res.status(400).json({error:'Statut invalide.'});
  const staff=await q(`SELECT 1 FROM social_groups g WHERE g.id=$1 AND (g.owner_id=$2 OR EXISTS(SELECT 1 FROM group_moderators m JOIN group_members gm ON gm.group_id=m.group_id AND gm.user_id=m.user_id AND gm.status='active' WHERE m.group_id=g.id AND m.user_id=$2))`,[req.params.id,req.session.userId]); if(!staff.rowCount) return res.status(403).json({error:'Action réservée au propriétaire ou aux modérateurs.'});
  if(Number(req.params.userId)===Number(req.session.userId)) return res.status(400).json({error:'Vous ne pouvez pas modifier votre propre statut.'});
  const {rows}=await q('UPDATE group_members SET status=$3 WHERE group_id=$1 AND user_id=$2 RETURNING *',[req.params.id,req.params.userId,status]); if(!rows[0]) return res.status(404).json({error:'Demande de membre introuvable.'}); res.json({member:rows[0]});
}));
app.patch('/api/groups/:id/moderators/:userId',auth,asyncRoute(async(req,res)=>{const own=await q('SELECT id FROM social_groups WHERE id=$1 AND owner_id=$2',[req.params.id,req.session.userId]);if(!own.rowCount)return res.status(403).json({error:'Seul le créateur peut gérer les modérateurs.'});const member=await q("SELECT 1 FROM group_members WHERE group_id=$1 AND user_id=$2 AND status='active'",[req.params.id,req.params.userId]);if(!member.rowCount)return res.status(400).json({error:'Le membre doit d’abord rejoindre le groupe.'});if(req.body.is_moderator===true)await q('INSERT INTO group_moderators(group_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING',[req.params.id,req.params.userId]);else await q('DELETE FROM group_moderators WHERE group_id=$1 AND user_id=$2',[req.params.id,req.params.userId]);res.json({ok:true});}));
app.get('/api/groups/:id/posts',auth,asyncRoute(async(req,res)=>{
  const access=await q(`SELECT 1 FROM social_groups g WHERE g.id=$1 AND (g.visibility='public' OR g.owner_id=$2 OR EXISTS(SELECT 1 FROM group_members m WHERE m.group_id=g.id AND m.user_id=$2 AND m.status='active'))`,[req.params.id,req.session.userId]); if(!access.rowCount) return res.status(403).json({error:'Accès au groupe refusé.'});
  const {rows}=await q('SELECT p.*,u.full_name,u.avatar_url FROM group_posts p JOIN users u ON u.id=p.author_id WHERE p.group_id=$1 ORDER BY p.created_at DESC LIMIT 100',[req.params.id]); res.json({posts:rows});
}));
app.post('/api/groups/:id/posts',auth,asyncRoute(async(req,res)=>{
  const body=String(req.body.body||'').trim(); if(!body||body.length>5000) return res.status(400).json({error:'Publication invalide.'});
  const access=await q(`SELECT 1 FROM social_groups g WHERE g.id=$1 AND (g.owner_id=$2 OR EXISTS(SELECT 1 FROM group_members m WHERE m.group_id=g.id AND m.user_id=$2 AND m.status='active'))`,[req.params.id,req.session.userId]); if(!access.rowCount) return res.status(403).json({error:'Vous devez être membre actif du groupe.'});
  const {rows}=await q('INSERT INTO group_posts(group_id,author_id,body) VALUES($1,$2,$3) RETURNING *',[req.params.id,req.session.userId,body]); res.status(201).json({post:rows[0]});
}));
app.delete('/api/groups/:id/leave',auth,asyncRoute(async(req,res)=>{
  const g=await q('SELECT owner_id FROM social_groups WHERE id=$1',[req.params.id]);
  if(!g.rowCount) return res.status(404).json({error:'Groupe introuvable.'});
  if(Number(g.rows[0].owner_id)===Number(req.session.userId)) return res.status(409).json({error:'Le créateur doit transférer ou supprimer le groupe.'});
  await q('DELETE FROM group_members WHERE group_id=$1 AND user_id=$2',[req.params.id,req.session.userId]); res.json({ok:true});
}));
app.get('/api/groups/:id/members',auth,asyncRoute(async(req,res)=>{
  const staff=await q(`SELECT 1 FROM social_groups g WHERE g.id=$1 AND (g.owner_id=$2 OR EXISTS(SELECT 1 FROM group_moderators m JOIN group_members gm ON gm.group_id=m.group_id AND gm.user_id=m.user_id AND gm.status='active' WHERE m.group_id=g.id AND m.user_id=$2))`,[req.params.id,req.session.userId]);
  if(!staff.rowCount) return res.status(403).json({error:'Accès réservé à l’équipe de modération.'});
  const {rows}=await q(`SELECT gm.user_id,gm.status,gm.joined_at,u.full_name,u.avatar_url,EXISTS(SELECT 1 FROM group_moderators m WHERE m.group_id=gm.group_id AND m.user_id=gm.user_id) AS is_moderator FROM group_members gm JOIN users u ON u.id=gm.user_id WHERE gm.group_id=$1 ORDER BY gm.joined_at`,[req.params.id]); res.json({members:rows});
}));
app.get('/api/ads',asyncRoute(async(req,res)=>{ const {rows}=await q("SELECT id,title,body,media_url,target_url FROM advertisements WHERE status='approved' AND (starts_at IS NULL OR starts_at<=NOW()) AND (ends_at IS NULL OR ends_at>=NOW()) ORDER BY created_at DESC LIMIT 30"); res.json({ads:rows}); }));
app.post('/api/reports',auth,asyncRoute(async(req,res)=>{
  const {target_type,target_id,reason}=req.body||{}; if(!['user','shop','product','post','group'].includes(target_type)||!target_id||!String(reason||'').trim()) return res.status(400).json({error:'Signalement incomplet.'});
  const {rows}=await q('INSERT INTO content_reports(reporter_id,target_type,target_id,reason) VALUES($1,$2,$3,$4) RETURNING id,status',[req.session.userId,target_type,target_id,String(reason).trim().slice(0,1000)]); res.status(201).json({report:rows[0]});
}));
app.post('/api/users/:id/block',auth,asyncRoute(async(req,res)=>{ if(Number(req.params.id)===Number(req.session.userId)) return res.status(400).json({error:'Action impossible.'}); await q('INSERT INTO user_blocks(blocker_id,blocked_id) VALUES($1,$2) ON CONFLICT DO NOTHING',[req.session.userId,req.params.id]); res.json({blocked:true}); }));
app.delete('/api/users/:id/block',auth,asyncRoute(async(req,res)=>{ await q('DELETE FROM user_blocks WHERE blocker_id=$1 AND blocked_id=$2',[req.session.userId,req.params.id]); res.json({blocked:false}); }));

// Live event stream: notifications and message events (EventSource uses the authenticated session cookie).
app.get('/api/events',auth,(req,res)=>{
  res.set({'Content-Type':'text/event-stream','Cache-Control':'no-cache','Connection':'keep-alive','X-Accel-Buffering':'no'}); res.flushHeaders?.();
  const id=String(req.session.userId); if(!liveClients.has(id)) liveClients.set(id,new Set()); liveClients.get(id).add(res); res.write('event: ready\ndata: {}\n\n');
  const heartbeat=setInterval(()=>res.write(': ping\n\n'),25000);
  req.on('close',()=>{clearInterval(heartbeat);liveClients.get(id)?.delete(res);if(!liveClients.get(id)?.size)liveClients.delete(id);});
});

// Email/phone verification and password recovery. Tokens are stored only as SHA-256 hashes.
app.post('/api/account/verification/email',verificationLimiter,auth,asyncRoute(async(req,res)=>{
  const {rows}=await q('SELECT email,preferred_language FROM users WHERE id=$1',[req.session.userId]); if(!rows[0]?.email)return res.status(400).json({error:'Ajoutez d’abord une adresse e-mail.'});
  const raw=integrations.token(); await q("INSERT INTO account_tokens(user_id,token_hash,purpose,expires_at) VALUES($1,$2,'email_verify',NOW()+INTERVAL '30 minutes')",[req.session.userId,integrations.hashToken(raw)]);
  const url=`${process.env.APP_BASE_URL||`${req.protocol}://${req.get('host')}`}/verify-email?token=${raw}`;
  await integrations.sendEmail({to:rows[0].email,subject:locales.translate('Vérification de votre compte WinCash',rows[0].preferred_language),text:`${locales.translate('Confirmez votre adresse :',rows[0].preferred_language)} ${url}`}); res.json({ok:true,message:'Si le service e-mail est configuré, un lien de vérification a été envoyé.'});
}));
app.get('/api/account/verification/email/confirm',asyncRoute(async(req,res)=>{
  const h=integrations.hashToken(req.query.token||''); const {rows}=await q("UPDATE account_tokens SET consumed_at=NOW() WHERE token_hash=$1 AND purpose='email_verify' AND consumed_at IS NULL AND expires_at>NOW() RETURNING user_id",[h]);
  if(!rows[0])return res.status(400).json({error:'Lien invalide ou expiré.'}); await q('UPDATE users SET email_verified_at=NOW() WHERE id=$1',[rows[0].user_id]); res.json({ok:true,message:'Adresse e-mail vérifiée.'});
}));
app.post('/api/account/verification/phone',verificationLimiter,auth,asyncRoute(async(req,res)=>{
  const {rows}=await q('SELECT phone,preferred_language FROM users WHERE id=$1',[req.session.userId]); if(!rows[0]?.phone)return res.status(400).json({error:'Ajoutez d’abord un numéro de téléphone.'});
  const code=String(crypto.randomInt(100000,999999)); await q("INSERT INTO account_tokens(user_id,token_hash,purpose,expires_at) VALUES($1,$2,'phone_verify',NOW()+INTERVAL '10 minutes')",[req.session.userId,integrations.hashToken(code)]);
  await integrations.sendSms({to:rows[0].phone,body:`${locales.translate('Votre code WinCash :',rows[0].preferred_language)} ${code}`}); res.json({ok:true,message:'Si SMS est configuré, un code a été envoyé.'});
}));
app.post('/api/account/verification/phone/confirm',verificationLimiter,auth,asyncRoute(async(req,res)=>{
  const h=integrations.hashToken(req.body.code||''); const {rows}=await q("UPDATE account_tokens SET consumed_at=NOW() WHERE user_id=$1 AND token_hash=$2 AND purpose='phone_verify' AND consumed_at IS NULL AND expires_at>NOW() RETURNING user_id",[req.session.userId,h]); if(!rows[0])return res.status(400).json({error:'Code invalide ou expiré.'}); await q('UPDATE users SET phone_verified_at=NOW() WHERE id=$1',[req.session.userId]);res.json({ok:true});
}));
app.post('/api/password/forgot',authLimiter,asyncRoute(async(req,res)=>{
  const ident=String(req.body.identifier||'').trim(); const {rows}=await q('SELECT id,email,preferred_language FROM users WHERE (lower(email)=lower($1) OR phone=$1) AND deleted_at IS NULL',[ident]);
  if(rows[0]&&rows[0].email){const raw=integrations.token();await q("INSERT INTO account_tokens(user_id,token_hash,purpose,expires_at) VALUES($1,$2,'password_reset',NOW()+INTERVAL '30 minutes')",[rows[0].id,integrations.hashToken(raw)]);const url=`${process.env.APP_BASE_URL||`${req.protocol}://${req.get('host')}`}/reset-password?token=${raw}`;await integrations.sendEmail({to:rows[0].email,subject:locales.translate('Réinitialisation du mot de passe WinCash',rows[0].preferred_language),text:`${locales.translate('Réinitialisez votre mot de passe :',rows[0].preferred_language)} ${url}`});}
  res.json({ok:true,message:'Si le compte existe et possède un e-mail, les instructions ont été envoyées.'});
}));
app.post('/api/password/reset',authLimiter,asyncRoute(async(req,res)=>{
  const {token,password}=req.body||{};if(Buffer.byteLength(String(password||''),'utf8')<10||Buffer.byteLength(String(password||''),'utf8')>72)return res.status(400).json({error:'Le nouveau mot de passe doit contenir 10 à 72 octets.'});
  const client=await pool.connect();try{await client.query('BEGIN');const h=integrations.hashToken(token||'');const found=await client.query("UPDATE account_tokens SET consumed_at=NOW() WHERE token_hash=$1 AND purpose='password_reset' AND consumed_at IS NULL AND expires_at>NOW() RETURNING user_id",[h]);if(!found.rowCount){await client.query('ROLLBACK');return res.status(400).json({error:'Lien invalide ou expiré.'});}const hash=await bcrypt.hash(String(password),12);await client.query('UPDATE users SET password_hash=$2 WHERE id=$1',[found.rows[0].user_id,hash]);await client.query("DELETE FROM user_sessions WHERE sess->>'userId'=$1",[String(found.rows[0].user_id)]);await client.query('DELETE FROM account_tokens WHERE user_id=$1 AND purpose=\'password_reset\' AND consumed_at IS NULL',[found.rows[0].user_id]);await client.query('COMMIT');res.json({ok:true,message:'Mot de passe modifié. Connectez-vous à nouveau.'});}catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
}));
app.get('/api/notification-preferences',auth,asyncRoute(async(req,res)=>{const {rows}=await q('INSERT INTO notification_preferences(user_id) VALUES($1) ON CONFLICT(user_id) DO UPDATE SET user_id=EXCLUDED.user_id RETURNING *',[req.session.userId]);res.json({preferences:rows[0]});}));
app.patch('/api/notification-preferences',auth,asyncRoute(async(req,res)=>{const allowed=['in_app','email','sms','messages','orders','commissions','social'];const sets=[],vals=[req.session.userId];for(const k of allowed)if(typeof req.body[k]==='boolean'){vals.push(req.body[k]);sets.push(`${k}=$${vals.length}`);}if(!sets.length)return res.status(400).json({error:'Aucune préférence valide.'});await q('INSERT INTO notification_preferences(user_id) VALUES($1) ON CONFLICT(user_id) DO NOTHING',[req.session.userId]);const {rows}=await q(`UPDATE notification_preferences SET ${sets.join(',')},updated_at=NOW() WHERE user_id=$1 RETURNING *`,vals);res.json({preferences:rows[0]});}));
app.post('/api/users/:id/follow',auth,asyncRoute(async(req,res)=>{const id=Number(req.params.id);if(!id||id===Number(req.session.userId))return res.status(400).json({error:'Action impossible.'});await q('INSERT INTO user_follows(follower_id,followed_id) VALUES($1,$2) ON CONFLICT DO NOTHING',[req.session.userId,id]);await notify(id,'Nouvel abonné','Un membre suit maintenant votre profil.');res.json({following:true});}));
app.delete('/api/users/:id/follow',auth,asyncRoute(async(req,res)=>{await q('DELETE FROM user_follows WHERE follower_id=$1 AND followed_id=$2',[req.session.userId,req.params.id]);res.json({following:false});}));
app.get('/api/users/:id/profile',asyncRoute(async(req,res)=>{const {rows}=await q(`SELECT u.id,u.full_name,u.avatar_url,u.bio,u.created_at,(SELECT COUNT(*) FROM user_follows f WHERE f.followed_id=u.id)::int AS followers,(SELECT COUNT(*) FROM user_follows f WHERE f.follower_id=u.id)::int AS following FROM users u WHERE u.id=$1 AND u.is_active=TRUE AND u.deleted_at IS NULL`,[req.params.id]);if(!rows[0])return res.status(404).json({error:'Profil introuvable.'});res.json({profile:rows[0]});}));
app.get('/api/users/:id/followers',asyncRoute(async(req,res)=>{const {rows}=await q('SELECT u.id,u.full_name,u.avatar_url FROM user_follows f JOIN users u ON u.id=f.follower_id WHERE f.followed_id=$1 ORDER BY f.created_at DESC LIMIT 200',[req.params.id]);res.json({members:rows});}));
app.delete('/api/media/:id',auth,asyncRoute(async(req,res)=>{const {rows}=await q('SELECT * FROM media_assets WHERE id=$1 AND owner_id=$2',[req.params.id,req.session.userId]);if(!rows[0])return res.status(404).json({error:'Média introuvable.'});const result=await integrations.deleteObject({key:rows[0].storage_key});if(!result.configured)return res.status(503).json({error:'Stockage externe non configuré : média conservé.'});await q('DELETE FROM media_assets WHERE id=$1',[req.params.id]);res.json({ok:true});}));
app.post('/api/media/upload-url',auth,asyncRoute(async(req,res)=>{
  const {filename,mime_type,size}=req.body||{};
  const allowed=['image/jpeg','image/png','image/webp','video/mp4','video/webm','application/pdf','text/plain','application/vnd.openxmlformats-officedocument.wordprocessingml.document','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'];
  if(!allowed.includes(mime_type)||!Number.isInteger(Number(size))||Number(size)<1||Number(size)>25*1024*1024)return res.status(400).json({error:'Type ou taille de fichier non autorisé (25 Mo maximum).'});
  const ext=String(filename||'file').split('.').pop().replace(/[^a-z0-9]/gi,'').slice(0,8)||'bin';
  const key=`members/${req.session.userId}/pending/${Date.now()}-${crypto.randomBytes(8).toString('hex')}.${ext}`;
  const result=await integrations.createUploadUrl({key,contentType:mime_type,contentLength:Number(size)});
  if(production && process.env.AV_SCAN_REQUIRED !== 'false' && (!process.env.AV_SCAN_URL || !process.env.AV_SCAN_TOKEN)) return res.status(503).json({error:'Téléversement désactivé : le scanner antivirus doit être configuré en production.'});
  if(!result)return res.status(503).json({error:'Stockage objet non configuré. Configurez les variables S3_*.'});
  if(!result.publicUrl)return res.status(503).json({error:'Configurez S3_PUBLIC_URL pour rendre les médias accessibles.'});
  res.json({...result,expectedSize:Number(size),expectedType:mime_type});
}));
app.post('/api/media/confirm',auth,asyncRoute(async(req,res)=>{
  const {key,expected_size,expected_type}=req.body||{};
  if(typeof key!=='string'||!key.startsWith(`members/${req.session.userId}/pending/`)||key.length>500)return res.status(400).json({error:'Référence de média invalide.'});
  const meta=await integrations.inspectObject({key});
  if(!meta.configured)return res.status(503).json({error:'Stockage externe non configuré.'});
  const zipOffice=['application/vnd.openxmlformats-officedocument.wordprocessingml.document','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'].includes(String(expected_type));
  const signatureOk=meta.detectedType===String(expected_type)||(zipOffice&&meta.detectedType==='application/zip');
  if(meta.size!==Number(expected_size)||meta.contentType!==String(expected_type)||!signatureOk||meta.size<1||meta.size>25*1024*1024){
    await integrations.deleteObject({key}).catch(()=>{});
    return res.status(400).json({error:'Le fichier transféré ne correspond pas aux caractéristiques annoncées.'});
  }
  const base=(process.env.S3_PUBLIC_URL||'').replace(/\/$/,'');
  if(!base)return res.status(503).json({error:'Configurez S3_PUBLIC_URL.'});
  let scan;
  try{scan=await integrations.scanObject({key});}catch(e){await integrations.deleteObject({key}).catch(()=>{});return res.status(503).json({error:'Le contrôle antivirus est indisponible. Réessayez plus tard.'});}
  const antivirusRequired = production ? process.env.AV_SCAN_REQUIRED !== 'false' : process.env.AV_SCAN_REQUIRED === 'true';
  if(antivirusRequired&&!scan.configured){await integrations.deleteObject({key}).catch(()=>{});return res.status(503).json({error:'Le contrôle antivirus est obligatoire mais non configuré.'});}
  if(scan.configured&&!scan.clean){await integrations.deleteObject({key}).catch(()=>{});return res.status(400).json({error:'Le fichier a été refusé par le contrôle antivirus.'});}
  const publicUrl=`${base}/${key}`;
  const {rows}=await q('INSERT INTO media_assets(owner_id,storage_key,public_url,mime_type,byte_size) VALUES($1,$2,$3,$4,$5) RETURNING id,public_url',[req.session.userId,key,publicUrl,meta.contentType,meta.size]);
  res.status(201).json({media:rows[0]});
}));
app.post('/api/support/tickets',auth,asyncRoute(async(req,res)=>{const {subject,body}=req.body||{};if(!String(subject||'').trim()||!String(body||'').trim())return res.status(400).json({error:'Sujet et message obligatoires.'});const client=await pool.connect();try{await client.query('BEGIN');const t=await client.query('INSERT INTO support_tickets(user_id,subject) VALUES($1,$2) RETURNING *',[req.session.userId,String(subject).trim().slice(0,160)]);await client.query('INSERT INTO support_messages(ticket_id,author_id,body) VALUES($1,$2,$3)',[t.rows[0].id,req.session.userId,String(body).trim().slice(0,5000)]);await client.query('COMMIT');res.status(201).json({ticket:t.rows[0]});}catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}}));
app.get('/api/support/tickets',auth,asyncRoute(async(req,res)=>{const {rows}=await q('SELECT * FROM support_tickets WHERE user_id=$1 ORDER BY updated_at DESC',[req.session.userId]);res.json({tickets:rows});}));
app.get('/api/support/tickets/:id/messages',auth,asyncRoute(async(req,res)=>{const own=await q('SELECT id FROM support_tickets WHERE id=$1 AND user_id=$2',[req.params.id,req.session.userId]);if(!own.rowCount)return res.status(404).json({error:'Ticket introuvable.'});const {rows}=await q('SELECT m.*,u.full_name FROM support_messages m JOIN users u ON u.id=m.author_id WHERE ticket_id=$1 ORDER BY m.created_at',[req.params.id]);res.json({messages:rows});}));
app.post('/api/support/tickets/:id/messages',auth,asyncRoute(async(req,res)=>{const own=await q('SELECT id FROM support_tickets WHERE id=$1 AND user_id=$2 AND status NOT IN (\'closed\',\'resolved\')',[req.params.id,req.session.userId]);if(!own.rowCount)return res.status(404).json({error:'Ticket fermé ou introuvable.'});const body=String(req.body.body||'').trim();if(!body||body.length>5000)return res.status(400).json({error:'Message invalide.'});const {rows}=await q('INSERT INTO support_messages(ticket_id,author_id,body) VALUES($1,$2,$3) RETURNING *',[req.params.id,req.session.userId,body]);await q('UPDATE support_tickets SET updated_at=NOW() WHERE id=$1',[req.params.id]);res.status(201).json({message:rows[0]});}));

// Administration: no public signup can set is_admin. Bootstrap via ADMIN_EMAIL + ADMIN_PASSWORD.
app.get('/api/admin/overview',admin,asyncRoute(async(req,res)=>{
  const [users,shops,products,orders,commissions]=await Promise.all([
    q('SELECT COUNT(*)::int AS n FROM users WHERE deleted_at IS NULL'),
    q('SELECT COUNT(*)::int AS n FROM shops'),
    q('SELECT COUNT(*)::int AS n FROM products'),
    q('SELECT COUNT(*)::int AS n FROM orders'),
    q(`SELECT COALESCE(SUM(amount),0) AS n FROM commissions WHERE status IN ('pending','available')`)
  ]);
  res.json({users:users.rows[0].n,shops:shops.rows[0].n,products:products.rows[0].n,orders:orders.rows[0].n,commissions:commissions.rows[0].n});
}));
app.get('/api/admin/integrations',admin,(req,res)=>res.json({integrations:integrations.integrationStatus()}));
app.post('/api/admin/integrations/check',admin,asyncRoute(async(req,res)=>res.json({checks:await integrations.checkIntegrations()}))); 
app.get('/api/admin/users',admin,asyncRoute(async(req,res)=>{
  const {rows}=await q(`SELECT id,email,phone,full_name,roles,is_admin,is_active,created_at FROM users
    ORDER BY created_at DESC LIMIT 300`);
  res.json({users:rows});
}));
app.patch('/api/admin/users/:id/admin',admin,asyncRoute(async(req,res)=>{
  const {is_admin}=req.body||{};
  if(typeof is_admin!=='boolean') return res.status(400).json({error:'Valeur invalide.'});
  if(Number(req.params.id)===Number(req.session.userId) && !is_admin) return res.status(400).json({error:'Vous ne pouvez pas retirer votre propre accès ici.'});
  const client=await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock(837201)');
    if(!is_admin){const target=await client.query('SELECT is_admin FROM users WHERE id=$1 FOR UPDATE',[req.params.id]);if(!target.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Membre introuvable.'});}if(target.rows[0].is_admin){const count=await client.query('SELECT COUNT(*)::int AS n FROM users WHERE is_admin=TRUE AND is_active=TRUE AND deleted_at IS NULL');if(count.rows[0].n<=1){await client.query('ROLLBACK');return res.status(409).json({error:'Impossible de retirer le dernier administrateur actif.'});}}}
    const changed=await client.query('UPDATE users SET is_admin=$2 WHERE id=$1 RETURNING id,is_admin',[req.params.id,is_admin]);
    if(!changed.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Membre introuvable.'});}
    await client.query(`INSERT INTO audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,'user.admin_role','user',$2,$3)`,[req.session.userId,String(req.params.id),JSON.stringify({is_admin})]);
    await client.query('COMMIT');res.json({user:changed.rows[0]});
  } catch(e){await client.query('ROLLBACK');throw e;} finally{client.release();}
}));
app.get('/api/admin/reports',admin,asyncRoute(async(req,res)=>{ const {rows}=await q(`SELECT r.*,u.full_name AS reporter_name FROM content_reports r JOIN users u ON u.id=r.reporter_id ORDER BY r.created_at DESC LIMIT 300`); res.json({reports:rows}); }));
app.patch('/api/admin/reports/:id',admin,asyncRoute(async(req,res)=>{ const status=req.body.status; if(!['reviewing','resolved','dismissed'].includes(status)) return res.status(400).json({error:'Statut invalide.'}); const {rows}=await q('UPDATE content_reports SET status=$2 WHERE id=$1 RETURNING *',[req.params.id,status]); if(!rows[0]) return res.status(404).json({error:'Signalement introuvable.'}); await q('INSERT INTO audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,$2,$3,$4,$5)',[req.session.userId,'report.status','report',String(req.params.id),JSON.stringify({status})]); res.json({report:rows[0]}); }));
app.get('/api/admin/withdrawals',admin,asyncRoute(async(req,res)=>{ const {rows}=await q(`SELECT w.*,u.full_name,u.email,u.phone FROM withdrawal_requests w JOIN users u ON u.id=w.affiliate_id ORDER BY w.created_at DESC LIMIT 300`); res.json({withdrawals:rows}); }));
app.patch('/api/admin/withdrawals/:id',admin,asyncRoute(async(req,res)=>{ const {status,admin_note=''}=req.body||{}; if(!['approved','paid','rejected'].includes(status)) return res.status(400).json({error:'Statut invalide.'}); const {rows}=await q(`UPDATE withdrawal_requests SET status=$2,admin_note=$3,updated_at=NOW() WHERE id=$1 AND status IN ('pending','approved') RETURNING *`,[req.params.id,status,String(admin_note).slice(0,1000)]); if(!rows[0]) return res.status(409).json({error:'Demande introuvable ou déjà clôturée.'}); await q('INSERT INTO audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,$2,$3,$4,$5)',[req.session.userId,'withdrawal.status','withdrawal',String(req.params.id),JSON.stringify({status})]); await notify(rows[0].affiliate_id,'Demande de retrait mise à jour',status); res.json({withdrawal:rows[0]}); }));
app.get('/api/admin/orders',admin,asyncRoute(async(req,res)=>{ const {rows}=await q('SELECT * FROM orders ORDER BY created_at DESC LIMIT 500'); res.json({orders:rows}); }));
app.get('/api/admin/ads',admin,asyncRoute(async(req,res)=>{ const {rows}=await q('SELECT a.*,u.full_name AS owner_name FROM advertisements a JOIN users u ON u.id=a.owner_id ORDER BY a.created_at DESC LIMIT 300'); res.json({ads:rows}); }));
app.post('/api/ads',auth,asyncRoute(async(req,res)=>{ const {title,body='',media_url,target_url}=req.body||{}; if(!String(title||'').trim()||String(title).length>140||String(body).length>1500) return res.status(400).json({error:'Titre et description publicitaire invalides.'}); if(media_url && !validMediaRef(media_url)) return res.status(400).json({error:'Image publicitaire invalide.'}); const {rows}=await q('INSERT INTO advertisements(owner_id,title,body,media_url,target_url) VALUES($1,$2,$3,$4,$5) RETURNING *',[req.session.userId,String(title).trim(),body,media_url||null,target_url||null]); res.status(201).json({ad:rows[0],message:'Publicité envoyée pour validation.'}); }));
app.patch('/api/admin/ads/:id',admin,asyncRoute(async(req,res)=>{ const status=req.body.status; if(!['approved','rejected','paused'].includes(status)) return res.status(400).json({error:'Statut invalide.'}); const {rows}=await q('UPDATE advertisements SET status=$2 WHERE id=$1 RETURNING *',[req.params.id,status]); if(!rows[0]) return res.status(404).json({error:'Publicité introuvable.'}); await q('INSERT INTO audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,$2,$3,$4,$5)',[req.session.userId,'ad.status','advertisement',String(req.params.id),JSON.stringify({status})]); res.json({ad:rows[0]}); }));
app.patch('/api/products/:id',auth,asyncRoute(async(req,res)=>{ const {title,description,price,stock,stock_mode,commission_percent,delivery_fee,images,is_active}=req.body||{}; const own=await q('SELECT p.id FROM products p JOIN shops s ON s.id=p.shop_id WHERE p.id=$1 AND s.owner_id=$2',[req.params.id,req.session.userId]); if(!own.rowCount) return res.status(404).json({error:'Produit introuvable ou accès refusé.'}); if(price!==undefined&&(!Number.isFinite(Number(price))||Number(price)<=0)||commission_percent!==undefined&&(!Number.isFinite(Number(commission_percent))||Number(commission_percent)<=0||Number(commission_percent)>100)||stock!==undefined&&(!Number.isInteger(Number(stock))||Number(stock)<0)||delivery_fee!==undefined&&(!Number.isFinite(Number(delivery_fee))||Number(delivery_fee)<0)||stock_mode!==undefined&&!['tracked','on_demand'].includes(stock_mode)||images!==undefined&&!validImageList(images)) return res.status(400).json({error:'Données produit invalides.'}); const {rows}=await q(`UPDATE products SET title=COALESCE($2,title),description=COALESCE($3,description),price=COALESCE($4,price),stock=COALESCE($5,stock),stock_mode=COALESCE($6,stock_mode),commission_percent=COALESCE($7,commission_percent),delivery_fee=COALESCE($8,delivery_fee),images=COALESCE($9,images),is_active=COALESCE($10,is_active) WHERE id=$1 RETURNING *`,[req.params.id,title,description,price,stock,stock_mode,commission_percent,delivery_fee,images?JSON.stringify(images):null,is_active]); res.json({product:rows[0]}); }));
// Expanded administration: catalogue, shops, groups and moderation actions.
app.get('/api/admin/shops',admin,asyncRoute(async(req,res)=>{const {rows}=await q(`SELECT s.*,u.full_name AS owner_name FROM shops s JOIN users u ON u.id=s.owner_id ORDER BY s.created_at DESC LIMIT 500`);res.json({shops:rows});}));
app.patch('/api/admin/shops/:id',admin,asyncRoute(async(req,res)=>{const {name,description,is_active}=req.body||{};const sets=[],vals=[req.params.id];if(name!==undefined){vals.push(String(name).trim().slice(0,120));sets.push(`name=$${vals.length}`);}if(description!==undefined){vals.push(String(description).slice(0,2000));sets.push(`description=$${vals.length}`);}if(is_active!==undefined){vals.push(Boolean(is_active));sets.push(`is_active=$${vals.length}`);}if(!sets.length)return res.status(400).json({error:'Aucune modification.'});const {rows}=await q(`UPDATE shops SET ${sets.join(',')} WHERE id=$1 RETURNING *`,vals);if(!rows[0])return res.status(404).json({error:'Boutique introuvable.'});await q(`INSERT INTO audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,'shop.update','shop',$2,$3)`,[req.session.userId,String(req.params.id),JSON.stringify(req.body)]);res.json({shop:rows[0]});}));
app.get('/api/admin/products',admin,asyncRoute(async(req,res)=>{const {rows}=await q(`SELECT p.*,s.name AS shop_name,u.full_name AS owner_name FROM products p JOIN shops s ON s.id=p.shop_id JOIN users u ON u.id=p.owner_id ORDER BY p.created_at DESC LIMIT 500`);res.json({products:rows});}));
app.patch('/api/admin/products/:id',admin,asyncRoute(async(req,res)=>{const {is_active}=req.body||{};if(typeof is_active!=='boolean')return res.status(400).json({error:'is_active doit être booléen.'});const {rows}=await q('UPDATE products SET is_active=$2 WHERE id=$1 RETURNING *',[req.params.id,is_active]);if(!rows[0])return res.status(404).json({error:'Produit introuvable.'});await q(`INSERT INTO audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,'product.visibility','product',$2,$3)`,[req.session.userId,String(req.params.id),JSON.stringify({is_active})]);res.json({product:rows[0]});}));
app.patch('/api/admin/users/:id/status',admin,asyncRoute(async(req,res)=>{const {is_active}=req.body||{};if(typeof is_active!=='boolean')return res.status(400).json({error:'Valeur invalide.'});if(Number(req.params.id)===Number(req.session.userId)&&!is_active)return res.status(400).json({error:'Vous ne pouvez pas désactiver votre propre compte.'});const {rows}=await q('UPDATE users SET is_active=$2 WHERE id=$1 RETURNING id,is_active',[req.params.id,is_active]);if(!rows[0])return res.status(404).json({error:'Membre introuvable.'});await q(`INSERT INTO audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,'user.status','user',$2,$3)`,[req.session.userId,String(req.params.id),JSON.stringify({is_active})]);res.json({user:rows[0]});}));
app.get('/api/admin/media',admin,asyncRoute(async(req,res)=>{const {rows}=await q('SELECT m.*,u.full_name AS owner_name FROM media_assets m JOIN users u ON u.id=m.owner_id ORDER BY m.created_at DESC LIMIT 500');res.json({media:rows});}));
app.delete('/api/admin/media/:id',admin,asyncRoute(async(req,res)=>{const {rows}=await q('SELECT * FROM media_assets WHERE id=$1',[req.params.id]);if(!rows[0])return res.status(404).json({error:'Média introuvable.'});const result=await integrations.deleteObject({key:rows[0].storage_key});if(!result.configured)return res.status(503).json({error:'Stockage externe non configuré : média conservé.'});await q('DELETE FROM media_assets WHERE id=$1',[req.params.id]);await q(`INSERT INTO audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,'media.delete','media',$2,$3)`,[req.session.userId,String(req.params.id),JSON.stringify({owner_id:rows[0].owner_id,mime_type:rows[0].mime_type})]);res.json({ok:true});}));
app.get('/api/admin/groups',admin,asyncRoute(async(req,res)=>{const {rows}=await q(`SELECT g.*,u.full_name AS owner_name,(SELECT COUNT(*)::int FROM group_members gm WHERE gm.group_id=g.id AND gm.status='active') AS member_count FROM social_groups g JOIN users u ON u.id=g.owner_id ORDER BY g.created_at DESC LIMIT 300`);res.json({groups:rows});}));
app.patch('/api/admin/groups/:id',admin,asyncRoute(async(req,res)=>{const {visibility}=req.body||{};if(!['public','private','hidden'].includes(visibility))return res.status(400).json({error:'Visibilité invalide.'});if(visibility==='hidden'){const {rows}=await q('DELETE FROM social_groups WHERE id=$1 RETURNING id',[req.params.id]);if(!rows[0])return res.status(404).json({error:'Groupe introuvable.'});}else{const {rows}=await q('UPDATE social_groups SET visibility=$2 WHERE id=$1 RETURNING *',[req.params.id,visibility]);if(!rows[0])return res.status(404).json({error:'Groupe introuvable.'});}await q(`INSERT INTO audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,'group.moderate','group',$2,$3)`,[req.session.userId,String(req.params.id),JSON.stringify({visibility})]);res.json({ok:true});}));
app.get('/api/admin/posts',admin,asyncRoute(async(req,res)=>{const {rows}=await q(`SELECT p.*,u.full_name FROM posts p JOIN users u ON u.id=p.author_id ORDER BY p.created_at DESC LIMIT 300`);res.json({posts:rows});}));
app.delete('/api/admin/posts/:id',admin,asyncRoute(async(req,res)=>{const {rows}=await q('DELETE FROM posts WHERE id=$1 RETURNING id',[req.params.id]);if(!rows[0])return res.status(404).json({error:'Publication introuvable.'});await q(`INSERT INTO audit_logs(actor_id,action,target_type,target_id) VALUES($1,'post.delete','post',$2)`,[req.session.userId,String(req.params.id)]);res.json({ok:true});}));
app.get('/api/admin/settings',admin,asyncRoute(async(req,res)=>{const {rows}=await q('SELECT setting_key,setting_value,updated_at FROM platform_settings ORDER BY setting_key');res.json({settings:rows});}));
app.put('/api/admin/settings/:key',admin,asyncRoute(async(req,res)=>{const key=String(req.params.key);if(!/^[a-z][a-z0-9_.-]{1,79}$/.test(key))return res.status(400).json({error:'Clé invalide.'});const {rows}=await q('INSERT INTO platform_settings(setting_key,setting_value,updated_by) VALUES($1,$2,$3) ON CONFLICT(setting_key) DO UPDATE SET setting_value=EXCLUDED.setting_value,updated_by=EXCLUDED.updated_by,updated_at=NOW() RETURNING *',[key,JSON.stringify(req.body.value??{}),req.session.userId]);await q("INSERT INTO audit_logs(actor_id,action,target_type,target_id,details) VALUES($1,'settings.update','setting',$2,$3)",[req.session.userId,key,JSON.stringify({value:req.body.value})]);res.json({setting:rows[0]});}));
app.get('/api/admin/support/tickets',admin,asyncRoute(async(req,res)=>{const {rows}=await q('SELECT t.*,u.full_name,u.email,u.phone FROM support_tickets t JOIN users u ON u.id=t.user_id ORDER BY t.updated_at DESC LIMIT 300');res.json({tickets:rows});}));
app.patch('/api/admin/support/tickets/:id',admin,asyncRoute(async(req,res)=>{const {status,priority}=req.body||{};if(status&&!['open','in_progress','resolved','closed'].includes(status)||priority&&!['low','normal','high','urgent'].includes(priority))return res.status(400).json({error:'Statut/priorité invalide.'});const {rows}=await q('UPDATE support_tickets SET status=COALESCE($2,status),priority=COALESCE($3,priority),updated_at=NOW() WHERE id=$1 RETURNING *',[req.params.id,status||null,priority||null]);if(!rows[0])return res.status(404).json({error:'Ticket introuvable.'});res.json({ticket:rows[0]});}));
app.post('/api/admin/support/tickets/:id/messages',admin,asyncRoute(async(req,res)=>{const body=String(req.body.body||'').trim();if(!body||body.length>5000)return res.status(400).json({error:'Message invalide.'});const {rows}=await q('INSERT INTO support_messages(ticket_id,author_id,body) VALUES($1,$2,$3) RETURNING *',[req.params.id,req.session.userId,body]);const t=await q('SELECT user_id FROM support_tickets WHERE id=$1',[req.params.id]);if(t.rows[0])await notify(t.rows[0].user_id,'Réponse du support WinCash',body.slice(0,160));res.status(201).json({message:rows[0]});}));
app.get('/api/admin/audit-logs',admin,asyncRoute(async(req,res)=>{const {rows}=await q('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 300');res.json({logs:rows});}));
app.get('/admin', (req,res)=>res.sendFile(path.join(__dirname,'public','admin.html')));
app.get('/verify-email',(req,res)=>res.sendFile(path.join(__dirname,'public','verify-email.html')));
app.get('/reset-password',(req,res)=>res.sendFile(path.join(__dirname,'public','reset-password.html')));
app.use('/api', (err,req,res,next)=>{ console.error(err); if(err.type==='entity.too.large') return res.status(413).json({error:'Fichier ou requête trop volumineux.'}); if(err instanceof SyntaxError && err.status===400 && 'body' in err) return res.status(400).json({error:'JSON invalide.'}); if(err.code==='23505') return res.status(409).json({error:'Un compte utilise déjà cet e-mail ou ce téléphone.'}); if(err.code==='23503') return res.status(400).json({error:'Référence introuvable.'}); res.status(500).json({error:'Erreur serveur. Consultez les journaux.'}); });
app.use((err,req,res,next)=>{ console.error(err); res.status(500).send('Erreur serveur'); });

async function init(){
  if(!process.env.DATABASE_URL) throw new Error('DATABASE_URL manquant.');
  if(production && (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32)) throw new Error('SESSION_SECRET doit contenir au moins 32 caractères en production.');
  const schema=fs.readFileSync(path.join(__dirname,'sql','schema.sql'),'utf8');
  await q(schema);
  // Idempotent compatibility additions for earlier databases.
  await q('ALTER TABLE users ADD COLUMN IF NOT EXISTS is_admin BOOLEAN NOT NULL DEFAULT FALSE');
  await q('ALTER TABLE shops ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT TRUE');
  await q('ALTER TABLE users ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ');
  await q("ALTER TABLE orders ADD COLUMN IF NOT EXISTS delivery_method TEXT NOT NULL DEFAULT 'agreement'");
  await q('ALTER TABLE orders ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()');
  await q("ALTER TABLE products ADD COLUMN IF NOT EXISTS stock_mode TEXT NOT NULL DEFAULT 'on_demand'");
  await q("UPDATE products SET stock_mode='tracked' WHERE stock>0 AND stock_mode='on_demand'");
  await q('ALTER TABLE users DROP CONSTRAINT IF EXISTS users_check');
  await q(`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='users_identity_or_deleted_check') THEN ALTER TABLE users ADD CONSTRAINT users_identity_or_deleted_check CHECK (email IS NOT NULL OR phone IS NOT NULL OR deleted_at IS NOT NULL); END IF; END $$`);
  if(process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD){
    const email=process.env.ADMIN_EMAIL.trim().toLowerCase();
    const hash=await bcrypt.hash(process.env.ADMIN_PASSWORD,12);
    await q(`INSERT INTO users(email,password_hash,full_name,roles,is_admin)
      VALUES($1,$2,'WinCash Admin',ARRAY['customer']::TEXT[],TRUE)
      ON CONFLICT(email) DO UPDATE SET is_admin=TRUE,password_hash=EXCLUDED.password_hash,is_active=TRUE,deleted_at=NULL`,[email,hash]);
  }
}
init().then(()=>app.listen(port,'0.0.0.0',()=>console.log(`WinCash listening on ${port}`)))
  .catch(e=>{console.error('Startup failed:',e);process.exit(1);});

module.exports=app;
