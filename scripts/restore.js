import 'dotenv/config';
import fs from 'node:fs/promises';
import {spawn} from 'node:child_process';
import {backupKey,decryptBackup} from '../src/backup.js';

const file=process.argv[2];
if(!file)throw Error('Usage: npm run backup:restore -- <encrypted-backup-file>');
if(!process.env.BACKUP_ENCRYPTION_KEY)throw Error('Set BACKUP_ENCRYPTION_KEY to restore a backup.');
const key=backupKey(process.env.BACKUP_ENCRYPTION_KEY);
const encrypted=await fs.readFile(file);
const sql=decryptBackup(encrypted,key);
const mysql=spawn('mysql',['--host',process.env.DB_HOST||'127.0.0.1','--port',String(process.env.DB_PORT||3306),'--user',process.env.DB_USER||'coers',process.env.DB_NAME||'coers'],{env:{...process.env,MYSQL_PWD:process.env.DB_PASSWORD||''},stdio:['pipe','inherit','inherit']});
mysql.stdin.end(sql);
const code=await new Promise((resolve,reject)=>{mysql.on('error',reject);mysql.on('close',resolve);});
if(code!==0)throw Error(`mysql restore exited with status ${code}`);
console.log(`Backup restored to ${process.env.DB_NAME||'coers'}.`);
