import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {existsSync,readFileSync} from 'node:fs';
import {mkdtemp,readFile,readdir,rm} from 'node:fs/promises';
import {Readable} from 'node:stream';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import dotenv from 'dotenv';
import {hashPassword,checkPassword,encrypt,decrypt,inspectFile} from '../src/security.js';
import {safeCell} from '../src/reports.js';
import {schemaSQL} from '../src/schema.js';
import {isAllowedOrigin} from '../src/origin.js';
import {backupKey,backupMailOptions,encryptBackup,encryptBackupStream,decryptBackup} from '../src/backup.js';
test('password hashing uses independent salts and rejects wrong passwords',async()=>{const a=await hashPassword('a long test password'),b=await hashPassword('a long test password');assert.notEqual(a,b);assert.equal(await checkPassword('a long test password',a),true);assert.equal(await checkPassword('incorrect',a),false);});
test('bcrypt hashes authenticate and backup ciphertext is tamper-evident',()=>{const key=backupKey('11'.repeat(32));const encrypted=encryptBackup(Buffer.from('CREATE TABLE test(id INT);'),key);assert.equal(decryptBackup(encrypted,key).toString(),'CREATE TABLE test(id INT);');encrypted[30]^=1;assert.throws(()=>decryptBackup(encrypted,key));});
test('streamed backups stay encrypted and remove partial output after failure',async()=>{
 const dir=await mkdtemp(path.join(os.tmpdir(),'coers-backup-test-')),key=backupKey('22'.repeat(32)),output=path.join(dir,'backup.sql.enc');
 try{
  await encryptBackupStream(Readable.from([Buffer.from('synthetic schema only')]),output,key);
  assert.equal(decryptBackup(await readFile(output),key).toString(),'synthetic schema only');
  assert.deepEqual(await readdir(dir),['backup.sql.enc']);
  const broken=Readable.from((async function*(){yield Buffer.from('partial');throw Error('stream failed');})());
  await assert.rejects(encryptBackupStream(broken,path.join(dir,'failed.sql.enc'),key),/stream failed/);
  assert.deepEqual(await readdir(dir),['backup.sql.enc']);
 }finally{await rm(dir,{recursive:true,force:true});}
});
test('backup failure notifications require TLS for STARTTLS connections',()=>{
 const starttls=backupMailOptions({SMTP_HOST:'mail.example.test',SMTP_PORT:'587'});
 assert.equal(starttls.requireTLS,true);assert.equal(starttls.tls.minVersion,'TLSv1.2');
 const implicit=backupMailOptions({SMTP_HOST:'mail.example.test',SMTP_PORT:'465'});
 assert.equal(implicit.secure,true);assert.equal(implicit.requireTLS,false);
 assert.throws(()=>backupMailOptions({SMTP_USER:'mail-user'}),/Configure both SMTP_USER and SMTP_PASSWORD/);
});
test('example environment template leaves credentials and encryption keys blank',()=>{
 const template=readFileSync(new URL('../.env.example',import.meta.url),'utf8');
 for(const name of ['DB_PASSWORD','MYSQL_ROOT_PASSWORD','FILE_ENCRYPTION_KEY','BACKUP_ENCRYPTION_KEY','SMTP_PASSWORD'])
  assert.match(template,new RegExp('^'+name+'=$','m'));
});
test('initial SQL file defines schema without inserting learner records',()=>{
 const schema=readFileSync(new URL('../database/001_initial.sql',import.meta.url),'utf8');
 assert.doesNotMatch(schema,/\b(?:INSERT|REPLACE)\s+INTO\b/i);
});
test('encrypted documents authenticate their ciphertext',()=>{const k=randomBytes(32),plain=Buffer.from('private learner document'),data=encrypt(plain,k);assert.equal(data.includes(plain),false);assert.deepEqual(decrypt(data,k),plain);data[30]^=1;assert.throws(()=>decrypt(data,k));});
test('file type spoofing is rejected',()=>{assert.throws(()=>inspectFile(Buffer.from('<script>alert(1)</script>'),'birth.pdf','application/pdf'));assert.throws(()=>inspectFile(Buffer.from('%PDF-1.4'),'birth.png','image/png'));assert.equal(inspectFile(Buffer.from('%PDF-1.4\n%%EOF'),'birth.pdf','application/pdf'),'application/pdf');});
test('CSV values cannot become spreadsheet formulas',()=>{for(const s of ['=1+1','+cmd','@SUM(A1)',' -12'])assert.equal(safeCell(s).startsWith("'"),true);assert.equal(safeCell('123456789012'),'123456789012');});
test('database migration creates private expiring password reset token storage',()=>{const sql=schemaSQL();assert.match(sql,/CREATE TABLE IF NOT EXISTS password_reset_tokens/);assert.match(sql,/token_hash CHAR\(64\) PRIMARY KEY/);assert.match(sql,/FOREIGN KEY\(user_id\) REFERENCES users\(id\)/);});
test('origin check allows local aliases and normalizes configured trailing slash only in development',()=>{assert.equal(isAllowedOrigin(undefined,'http://localhost:3000'),true);assert.equal(isAllowedOrigin('http://localhost:3000','http://localhost:3000'),true);assert.equal(isAllowedOrigin('http://localhost:3000','http://localhost:3000/'),true);assert.equal(isAllowedOrigin('http://127.0.0.1:3000','http://localhost:3000'),true);assert.equal(isAllowedOrigin('http://localhost:3001','http://localhost:3000'),false);assert.equal(isAllowedOrigin('https://localhost:3000','http://localhost:3000'),false);assert.equal(isAllowedOrigin('https://attacker.example','http://localhost:3000'),false);assert.equal(isAllowedOrigin('http://localhost:3000/path','http://localhost:3000'),false);assert.equal(isAllowedOrigin('http://127.0.0.1:3000','http://localhost:3000',true),false);});
test('project .env is loaded from the project root when launched from another directory',{skip:!existsSync(new URL('../.env',import.meta.url))},()=>{const projectRoot=fileURLToPath(new URL('../',import.meta.url)),envPath=path.join(projectRoot,'.env'),values=dotenv.parse(readFileSync(envPath)),env={...process.env};for(const key of ['DB_HOST','DB_PORT','DB_NAME','DB_USER','DB_PASSWORD','PORT','APP_ORIGIN','FILE_ENCRYPTION_KEY','UPLOAD_DIR','NODE_ENV','SMTP_HOST','SMTP_PORT','SMTP_SECURE','SMTP_USER','SMTP_PASSWORD','MAIL_FROM','TRUST_PROXY'])delete env[key];const source=`import {config} from ${JSON.stringify(new URL('../src/config.js',import.meta.url).href)};process.stdout.write(JSON.stringify({database:config.db.database,passwordConfigured:Boolean(config.db.password),origin:config.origin}));`;const result=spawnSync(process.execPath,['--input-type=module','-e',source],{cwd:os.tmpdir(),env,encoding:'utf8'});assert.equal(result.status,0,result.stderr);assert.deepEqual(JSON.parse(result.stdout),{database:values.DB_NAME||'coers',passwordConfigured:!!values.DB_PASSWORD,origin:new URL(values.APP_ORIGIN||'http://localhost:3000').origin});});
