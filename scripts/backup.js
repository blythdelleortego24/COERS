import 'dotenv/config';
import fs from 'node:fs/promises';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import nodemailer from 'nodemailer';
import {backupKey,backupMailOptions,encryptBackupStream} from '../src/backup.js';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const dir=path.resolve(root,process.env.BACKUP_DIR||'./backups');
const retention=Number(process.env.BACKUP_RETENTION_DAYS||30);
if(!Number.isInteger(retention)||retention<1)throw Error('BACKUP_RETENTION_DAYS must be a positive integer.');
if(!process.env.BACKUP_ENCRYPTION_KEY)throw Error('Set BACKUP_ENCRYPTION_KEY before creating backups.');
const key=backupKey(process.env.BACKUP_ENCRYPTION_KEY);
await fs.mkdir(dir,{recursive:true,mode:0o700});
const stamp=new Date().toISOString().replace(/[:.]/g,'-');
const encryptedPath=path.join(dir,`coers-${stamp}.sql.enc`);

const args=['--single-transaction','--routines','--triggers','--events','--hex-blob','--host',process.env.DB_HOST||'127.0.0.1','--port',String(process.env.DB_PORT||3306),'--user',process.env.DB_USER||'coers',process.env.DB_NAME||'coers'];
const dump=spawn('mysqldump',args,{env:{...process.env,MYSQL_PWD:process.env.DB_PASSWORD||''},stdio:['ignore','pipe','pipe']});
let stderr='';
dump.stderr.on('data',chunk=>{stderr=(stderr+chunk.toString()).slice(-8192);});
const exitPromise=new Promise((resolve,reject)=>{
 dump.once('error',reject);
 dump.once('close',resolve);
});
const [exitResult,backupResult]=await Promise.allSettled([
 exitPromise,
 encryptBackupStream(dump.stdout,encryptedPath,key)
]);
const exitCode=exitResult.status==='fulfilled'?exitResult.value:null;
const failure=exitResult.status==='rejected'?exitResult.reason:
 backupResult.status==='rejected'?backupResult.reason:
 exitCode!==0?Error(`mysqldump exited with status ${exitCode}.`):null;
if(failure){
 if(!dump.killed&&dump.exitCode===null)dump.kill();
 await fs.unlink(encryptedPath).catch(error=>{if(error.code!=='ENOENT')throw error;});
 const message=backupResult.status==='rejected'?`Encrypted backup failed: ${failure.message}`:`mysqldump failed: ${stderr.trim()||failure.message}`;
 if(process.env.SMTP_HOST&&process.env.MAIL_FROM){
  try{
   const transport=nodemailer.createTransport(backupMailOptions());
   await transport.sendMail({from:process.env.MAIL_FROM,to:process.env.BACKUP_NOTIFY_EMAIL||process.env.MAIL_FROM,subject:'CAIS-OERS backup failure',text:message});
  }catch(error){console.error('Backup failure notification failed:',error.code||error.name);}
 }
 throw Error(message,{cause:failure});
}
const cutoff=Date.now()-retention*86400000;
for(const name of await fs.readdir(dir)){
 if(!/^coers-.+\.sql\.enc$/.test(name))continue;
 const file=path.join(dir,name);
 const stat=await fs.stat(file);
 if(stat.isFile()&&stat.mtimeMs<cutoff)await fs.unlink(file);
}
console.log(`Encrypted database backup created: ${encryptedPath}`);
