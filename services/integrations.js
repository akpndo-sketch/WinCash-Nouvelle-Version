'use strict';
const crypto = require('crypto');

function token() { return crypto.randomBytes(32).toString('hex'); }
function hashToken(value) { return crypto.createHash('sha256').update(String(value)).digest('hex'); }

async function sendEmail({to, subject, text, html}) {
  if (!process.env.SMTP_HOST || !process.env.SMTP_USER || !process.env.SMTP_PASS) {
    console.warn('Email non envoyé : configuration SMTP absente.');
    return {configured:false};
  }
  const nodemailer = require('nodemailer');
  const transporter = nodemailer.createTransport({host:process.env.SMTP_HOST,port:Number(process.env.SMTP_PORT||587),secure:process.env.SMTP_SECURE==='true',auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASS}});
  await transporter.sendMail({from:process.env.EMAIL_FROM||process.env.SMTP_USER,to,subject,text,html});
  return {configured:true};
}

async function sendSms({to, body}) {
  const {TWILIO_ACCOUNT_SID:sid,TWILIO_AUTH_TOKEN:auth,TWILIO_FROM:from}=process.env;
  if (!sid || !auth || !from) { console.warn('SMS non envoyé : configuration Twilio absente.'); return {configured:false}; }
  const form = new URLSearchParams({To:to,From:from,Body:body});
  const response = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`, {method:'POST',headers:{Authorization:'Basic '+Buffer.from(`${sid}:${auth}`).toString('base64'),'Content-Type':'application/x-www-form-urlencoded'},body:form});
  if (!response.ok) throw new Error(`Twilio SMS error ${response.status}`);
  return {configured:true};
}

async function createUploadUrl({key,contentType,contentLength}) {
  const required=['S3_BUCKET','S3_REGION','S3_ACCESS_KEY_ID','S3_SECRET_ACCESS_KEY'];
  if(required.some(k=>!process.env[k])) return null;
  const {S3Client,PutObjectCommand}=require('@aws-sdk/client-s3');
  const {getSignedUrl}=require('@aws-sdk/s3-request-presigner');
  const client=new S3Client({region:process.env.S3_REGION,endpoint:process.env.S3_ENDPOINT||undefined,forcePathStyle:!!process.env.S3_ENDPOINT,credentials:{accessKeyId:process.env.S3_ACCESS_KEY_ID,secretAccessKey:process.env.S3_SECRET_ACCESS_KEY}});
  const command=new PutObjectCommand({Bucket:process.env.S3_BUCKET,Key:key,ContentType:contentType,ContentLength:contentLength});
  const uploadUrl=await getSignedUrl(client,command,{expiresIn:600});
  const base=(process.env.S3_PUBLIC_URL||'').replace(/\/$/,'');
  const publicUrl=base?`${base}/${key}`:(!process.env.S3_ENDPOINT?`https://${process.env.S3_BUCKET}.s3.${process.env.S3_REGION}.amazonaws.com/${key}`:null);
  return {uploadUrl,publicUrl,key};
}

function detectMime(bytes){
  if(bytes.length>=3&&bytes[0]===0xff&&bytes[1]===0xd8&&bytes[2]===0xff)return 'image/jpeg';
  if(bytes.length>=8&&bytes.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10])))return 'image/png';
  if(bytes.length>=12&&bytes.toString('ascii',0,4)==='RIFF'&&bytes.toString('ascii',8,12)==='WEBP')return 'image/webp';
  if(bytes.subarray(0,5).toString('ascii')==='%PDF-')return 'application/pdf';
  if(bytes.length>=8&&bytes.toString('ascii',4,8)==='ftyp')return 'video/mp4';
  if(bytes.length>=4&&bytes.subarray(0,4).equals(Buffer.from([0x1a,0x45,0xdf,0xa3])))return 'video/webm';
  if(bytes.length>=4&&bytes[0]===0x50&&bytes[1]===0x4b&&[3,5,7].includes(bytes[2])&&[4,6,8].includes(bytes[3]))return 'application/zip';
  if(bytes.length&&!bytes.includes(0))return 'text/plain';
  return 'application/octet-stream';
}

async function inspectObject({key}) {
  const required=['S3_BUCKET','S3_REGION','S3_ACCESS_KEY_ID','S3_SECRET_ACCESS_KEY'];
  if(required.some(k=>!process.env[k])) return {configured:false};
  const {S3Client,HeadObjectCommand,GetObjectCommand}=require('@aws-sdk/client-s3');
  const client=new S3Client({region:process.env.S3_REGION,endpoint:process.env.S3_ENDPOINT||undefined,forcePathStyle:!!process.env.S3_ENDPOINT,credentials:{accessKeyId:process.env.S3_ACCESS_KEY_ID,secretAccessKey:process.env.S3_SECRET_ACCESS_KEY}});
  const head=await client.send(new HeadObjectCommand({Bucket:process.env.S3_BUCKET,Key:key}));
  const sample=await client.send(new GetObjectCommand({Bucket:process.env.S3_BUCKET,Key:key,Range:'bytes=0-31'}));
  const bytes=Buffer.from(await sample.Body.transformToByteArray());
  return {configured:true,size:Number(head.ContentLength||0),contentType:String(head.ContentType||''),detectedType:detectMime(bytes),etag:String(head.ETag||'').replaceAll('"','')};
}
async function checkIntegrations(){
  const result={email:{configured:false,ok:false},sms:{configured:false,ok:false},storage:{configured:false,ok:false},antivirus:{configured:false,ok:false}};
  if(process.env.SMTP_HOST&&process.env.SMTP_USER&&process.env.SMTP_PASS){result.email.configured=true;try{const nodemailer=require('nodemailer');const t=nodemailer.createTransport({host:process.env.SMTP_HOST,port:Number(process.env.SMTP_PORT||587),secure:process.env.SMTP_SECURE==='true',auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASS}});await t.verify();result.email.ok=true;result.email.message='Connexion SMTP vérifiée.';}catch(e){result.email.message='Échec de connexion SMTP.';}}
  const sid=process.env.TWILIO_ACCOUNT_SID,auth=process.env.TWILIO_AUTH_TOKEN;
  if(sid&&auth&&process.env.TWILIO_FROM){result.sms.configured=true;try{const r=await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sid}.json`,{headers:{Authorization:'Basic '+Buffer.from(`${sid}:${auth}`).toString('base64')}});result.sms.ok=r.ok;result.sms.message=r.ok?'Authentification Twilio vérifiée.':'Échec de vérification Twilio.';}catch(e){result.sms.message='Service Twilio inaccessible.';}}
  if(process.env.S3_BUCKET&&process.env.S3_REGION&&process.env.S3_ACCESS_KEY_ID&&process.env.S3_SECRET_ACCESS_KEY){result.storage.configured=true;try{const {S3Client,HeadBucketCommand}=require('@aws-sdk/client-s3');const c=new S3Client({region:process.env.S3_REGION,endpoint:process.env.S3_ENDPOINT||undefined,forcePathStyle:!!process.env.S3_ENDPOINT,credentials:{accessKeyId:process.env.S3_ACCESS_KEY_ID,secretAccessKey:process.env.S3_SECRET_ACCESS_KEY}});await c.send(new HeadBucketCommand({Bucket:process.env.S3_BUCKET}));result.storage.ok=true;result.storage.message='Accès au compartiment vérifié.';}catch(e){result.storage.message='Échec de vérification du stockage.';}}
  if(process.env.AV_SCAN_URL&&process.env.AV_SCAN_TOKEN){result.antivirus.configured=true;result.antivirus.checked=false;result.antivirus.message='Scanner configuré ; le contrôle réel sera exécuté lors de chaque confirmation de fichier.';}
  return result;
}
async function scanObject({key}){
  if(!process.env.AV_SCAN_URL||!process.env.AV_SCAN_TOKEN)return {configured:false,clean:false};
  const r=await fetch(process.env.AV_SCAN_URL,{method:'POST',headers:{Authorization:`Bearer ${process.env.AV_SCAN_TOKEN}`,'Content-Type':'application/json'},body:JSON.stringify({bucket:process.env.S3_BUCKET,key,region:process.env.S3_REGION,endpoint:process.env.S3_ENDPOINT||null})});
  if(!r.ok)throw new Error('Échec du service antivirus.');
  const data=await r.json();return {configured:true,clean:data.clean===true};
}

function integrationStatus(){return {
  email:!!(process.env.SMTP_HOST&&process.env.SMTP_USER&&process.env.SMTP_PASS),
  sms:!!(process.env.TWILIO_ACCOUNT_SID&&process.env.TWILIO_AUTH_TOKEN&&process.env.TWILIO_FROM),
  storage:!!(process.env.S3_BUCKET&&process.env.S3_REGION&&process.env.S3_ACCESS_KEY_ID&&process.env.S3_SECRET_ACCESS_KEY&&process.env.S3_PUBLIC_URL),
  antivirus:!!(process.env.AV_SCAN_URL&&process.env.AV_SCAN_TOKEN)
};}

async function deleteObject({key}) {
  const required=['S3_BUCKET','S3_REGION','S3_ACCESS_KEY_ID','S3_SECRET_ACCESS_KEY'];
  if(required.some(k=>!process.env[k])) return {configured:false};
  const {S3Client,DeleteObjectCommand}=require('@aws-sdk/client-s3');
  const client=new S3Client({region:process.env.S3_REGION,endpoint:process.env.S3_ENDPOINT||undefined,forcePathStyle:!!process.env.S3_ENDPOINT,credentials:{accessKeyId:process.env.S3_ACCESS_KEY_ID,secretAccessKey:process.env.S3_SECRET_ACCESS_KEY}});
  await client.send(new DeleteObjectCommand({Bucket:process.env.S3_BUCKET,Key:key}));
  return {configured:true};
}
module.exports={token,hashToken,sendEmail,sendSms,createUploadUrl,inspectObject,integrationStatus,checkIntegrations,scanObject,detectMime,deleteObject};
