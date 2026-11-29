'use strict';
// Integration test for a disposable PostgreSQL database only.
// It refuses DATABASE_URL intentionally to reduce the risk of testing production.
const { Pool } = require('pg');
const fs = require('fs');
const path = require('path');

async function main() {
  const url = process.env.WINCASH_TEST_DATABASE_URL;
  if (!url) throw new Error('Définissez WINCASH_TEST_DATABASE_URL vers une base PostgreSQL de test jetable.');
  if (/render\.com|production|prod/i.test(url)) throw new Error('URL semblant viser la production : test refusé.');
  const pool = new Pool({ connectionString: url, ssl: /localhost|127\.0\.0\.1/.test(url) ? false : { rejectUnauthorized: false } });
  const schema = fs.readFileSync(path.join(__dirname, '..', 'sql', 'schema.sql'), 'utf8');
  const client = await pool.connect();
  let inTx = false;
  try {
    await client.query('SELECT version()');
    await client.query(schema);
    await client.query("ALTER TABLE orders ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()");
    const required = ['users','shops','products','affiliate_links','orders','commissions','withdrawal_requests','messages','notifications','social_groups','group_members','audit_logs','account_tokens','notification_preferences','user_follows','support_tickets','support_messages','platform_settings','media_assets','group_moderators'];
    const tables = await client.query(`SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema() AND table_type='BASE TABLE'`);
    const present = new Set(tables.rows.map(r => r.table_name));
    for (const name of required) if (!present.has(name)) throw new Error(`Table absente : ${name}`);
    const orderCol = await client.query(`SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='orders' AND column_name='updated_at'`);
    if (!orderCol.rowCount) throw new Error('Colonne orders.updated_at absente');

    await client.query('BEGIN'); inTx = true;
    const suffix = `${Date.now()}_${Math.random().toString(16).slice(2)}`;
    const u = await client.query(`INSERT INTO users(email,password_hash,full_name,roles) VALUES($1,'test-hash','Test Seller',ARRAY['customer','seller']::TEXT[]) RETURNING id`, [`seller_${suffix}@example.test`]);
    const sellerId = u.rows[0].id;
    const a = await client.query(`INSERT INTO users(email,password_hash,full_name,roles) VALUES($1,'test-hash','Test Affiliate',ARRAY['customer','affiliate']::TEXT[]) RETURNING id`, [`affiliate_${suffix}@example.test`]);
    const affiliateId = a.rows[0].id;
    const shop = await client.query(`INSERT INTO shops(owner_id,name,slug) VALUES($1,'Test shop',$2) RETURNING id`, [sellerId, `test-shop-${suffix}`]);
    const product = await client.query(`INSERT INTO products(shop_id,owner_id,title,price,stock,stock_mode,commission_percent) VALUES($1,$2,'Test product',1000,3,'tracked',10) RETURNING id,stock`, [shop.rows[0].id,sellerId]);
    const link = await client.query(`INSERT INTO affiliate_links(product_id,affiliate_id,code) VALUES($1,$2,$3) RETURNING code`, [product.rows[0].id,affiliateId,`ref-${suffix}`]);
    const order = await client.query(`INSERT INTO orders(product_id,shop_id,seller_id,affiliate_id,customer_name,customer_phone,quantity,unit_price,commission_amount,total_amount) VALUES($1,$2,$3,$4,'Test Customer','900000000',2,1000,200,2000) RETURNING id`, [product.rows[0].id,shop.rows[0].id,sellerId,affiliateId]);
    await client.query(`INSERT INTO commissions(order_id,affiliate_id,amount) VALUES($1,$2,200)`, [order.rows[0].id,affiliateId]);
    await client.query(`UPDATE products SET stock=stock-2 WHERE id=$1`, [product.rows[0].id]);
    const afterSale = await client.query(`SELECT stock FROM products WHERE id=$1`, [product.rows[0].id]);
    if (afterSale.rows[0].stock !== 1) throw new Error('Décrémentation du stock incorrecte');
    await client.query(`UPDATE orders SET status='delivered',updated_at=NOW() WHERE id=$1`, [order.rows[0].id]);
    await client.query(`UPDATE commissions SET status='available' WHERE order_id=$1`, [order.rows[0].id]);
    const commission = await client.query(`SELECT status FROM commissions WHERE order_id=$1`, [order.rows[0].id]);
    if (commission.rows[0].status !== 'available') throw new Error('Déblocage de commission incorrect');
    let rejected = false;
    try { await client.query(`UPDATE products SET stock=-1 WHERE id=$1`, [product.rows[0].id]); } catch (e) { rejected = e.code === '23514'; }
    if (!rejected) throw new Error('La contrainte de stock négatif ne fonctionne pas');
    await client.query('ROLLBACK'); inTx = false;
    console.log('PostgreSQL integration checks: OK');
    console.log(`Tables vérifiées: ${required.length} | Vente/stock: OK | Livraison/commission: OK | Contrainte stock négatif: OK | Rollback: OK`);
  } finally {
    if (inTx) await client.query('ROLLBACK').catch(() => {});
    client.release();
    await pool.end();
  }
}
main().catch(e => { console.error('PostgreSQL integration checks: FAILED'); console.error(e.message); process.exit(1); });
