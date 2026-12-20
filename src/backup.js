import {createCipheriv,createDecipheriv,randomBytes} from 'node:crypto';
import {createReadStream,createWriteStream} from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pipeline} from 'node:stream/promises';

export function backupKey(value){
 if(!/^[0-9a-f]{64}$/i.test(value||''))throw Error('BACKUP_ENCRYPTION_KEY must be 64 hexadecimal characters.');
 return Buffer.from(value,'hex');
}
export function encryptBackup(buffer,key){
 const iv=randomBytes(12);
 const cipher=createCipheriv('aes-256-gcm',key,iv);
 const data=Buffer.concat([cipher.update(buffer),cipher.final()]);
 return Buffer.concat([iv,cipher.getAuthTag(),data]);
}
export function decryptBackup(buffer,key){
 if(buffer.length<28)throw Error('Invalid encrypted backup.');
 const decipher=createDecipheriv('aes-256-gcm',key,buffer.subarray(0,12));
 decipher.setAuthTag(buffer.subarray(12,28));
 return Buffer.concat([decipher.update(buffer.subarray(28)),decipher.final()]);
}
export async function encryptBackupStream(source,destination,key){
 const tempDir=await fs.mkdtemp(path.join(os.tmpdir(),'coers-backup-'));
 const ciphertextPath=path.join(tempDir,'ciphertext');
 const partialPath=destination+'.part';
 const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv);
 let complete=false;
 try{
  await pipeline(source,cipher,createWriteStream(ciphertextPath,{flags:'wx',mode:0o600}));
  await fs.writeFile(partialPath,Buffer.concat([iv,cipher.getAuthTag()]),{flag:'wx',mode:0o600});
  await pipeline(createReadStream(ciphertextPath),createWriteStream(partialPath,{flags:'a',mode:0o600}));
  await fs.rename(partialPath,destination);
  complete=true;
 }finally{
  await fs.unlink(ciphertextPath).catch(error=>{if(error.code!=='ENOENT')throw error;});
  await fs.rmdir(tempDir).catch(error=>{if(error.code!=='ENOENT')throw error;});
  if(!complete)await fs.unlink(partialPath).catch(error=>{if(error.code!=='ENOENT')throw error;});
 }
}
export function backupMailOptions(env=process.env){
 const port=Number(env.SMTP_PORT||587);
 if(!Number.isInteger(port)||port<1||port>65535)throw Error('SMTP_PORT must be a valid TCP port.');
 if(Boolean(env.SMTP_USER)!==Boolean(env.SMTP_PASSWORD))throw Error('Configure both SMTP_USER and SMTP_PASSWORD, or neither.');
 if(env.SMTP_SECURE&&!['true','false'].includes(env.SMTP_SECURE.toLowerCase()))throw Error('SMTP_SECURE must be true or false.');
 const secure=env.SMTP_SECURE?env.SMTP_SECURE==='true':port===465;
 return {host:env.SMTP_HOST,port,secure,auth:env.SMTP_USER?{user:env.SMTP_USER,pass:env.SMTP_PASSWORD}:undefined,requireTLS:!secure,tls:{minVersion:'TLSv1.2'},connectionTimeout:10000,greetingTimeout:10000,socketTimeout:15000};
}
