import {randomBytes,scrypt as scryptCallback,timingSafeEqual,createHash,createCipheriv,createDecipheriv} from 'node:crypto';
import {promisify} from 'node:util';
import bcrypt from 'bcryptjs';
const scrypt=promisify(scryptCallback);
export const digest=s=>createHash('sha256').update(s).digest('hex');
export async function hashPassword(password){return `bcrypt$${await bcrypt.hash(password,12)}`;}
export async function checkPassword(p,h){
 if(h?.startsWith('bcrypt$'))return bcrypt.compare(p,h.slice(7));
 if(!h?.startsWith('scrypt$'))return false;
 const [,salt,hex]=h.split('$');
 const k=await scrypt(p,salt,64);
 const expected=Buffer.from(hex,'hex');
 return expected.length===k.length&&timingSafeEqual(expected,k);
}
export function passwordHashNeedsUpgrade(h){return !h?.startsWith('bcrypt$');}
export const token=()=>randomBytes(32).toString('hex');
export function encrypt(bytes,key){const iv=randomBytes(12);const cipher=createCipheriv('aes-256-gcm',key,iv);const data=Buffer.concat([cipher.update(bytes),cipher.final()]);return Buffer.concat([iv,cipher.getAuthTag(),data]);}
export function decrypt(bytes,key){const decipher=createDecipheriv('aes-256-gcm',key,bytes.subarray(0,12));decipher.setAuthTag(bytes.subarray(12,28));return Buffer.concat([decipher.update(bytes.subarray(28)),decipher.final()]);}
export class HttpError extends Error{constructor(status,message,fields){super(message);this.status=status;this.fields=fields;}}
export function requireThat(condition,status,message){if(!condition)throw new HttpError(status,message);}
export function text(value,max=200){requireThat(typeof value==='string'&&value.length<=max,400,'Invalid text value');return value.trim();}
export function password(value){requireThat(typeof value==='string'&&value.length>=12&&value.length<=128&&value.trim().length>0,400,'Use a password between 12 and 128 characters.');return value;}
export function email(value){const v=text(value,190).toLowerCase();requireThat(/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v),400,'Enter a valid email address.');return v;}
export function inspectFile(buffer,name,mime,imagesOnly=false){
 const ext=name.split('.').pop()?.toLowerCase();
 const actual=buffer.subarray(0,5).toString()==='%PDF-'?'application/pdf':buffer.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10]))?'image/png':buffer[0]===255&&buffer[1]===216&&buffer[2]===255?'image/jpeg':buffer.subarray(0,4).toString()==='RIFF'&&buffer.subarray(8,12).toString()==='WEBP'?'image/webp':null;
 const exts={'application/pdf':['pdf'],'image/png':['png'],'image/jpeg':['jpg','jpeg'],'image/webp':['webp']};
 requireThat(actual&&actual===mime&&exts[actual].includes(ext)&&(!imagesOnly||actual!=='application/pdf')&&(imagesOnly||actual!=='image/webp'),400,'File contents, extension and type must match an allowed format.');
 requireThat(buffer.length>0&&buffer.length<=5*1024*1024,400,'Upload a file up to 5 MB.');return actual;
}
