import express from 'express';
import helmet from 'helmet';
import {rateLimit} from 'express-rate-limit';
import multer from 'multer';
import nodemailer from 'nodemailer';
import sharp from 'sharp';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import fs from 'node:fs/promises';
import {config} from './config.js';
import {isAllowedOrigin} from './origin.js';
import {pool,transaction,publicState} from './repository.js';
import {action,modelFor,editable} from './service.js';
import {token,digest,hashPassword,checkPassword,passwordHashNeedsUpgrade,encrypt,decrypt,inspectFile,requireThat as ok,HttpError,email,password,text} from './security.js';
import {report,sendReport} from './reports.js';
export const app=express();
app.disable('x-powered-by');if(process.env.TRUST_PROXY==='1')app.set('trust proxy',1);
app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'self'"],scriptSrc:["'self'","'unsafe-inline'","'unsafe-eval'"],styleSrc:["'self'","'unsafe-inline'"],imgSrc:["'self'",'data:','blob:'],fontSrc:["'self'"],connectSrc:["'self'"],objectSrc:["'none'"],frameAncestors:["'none'"],upgradeInsecureRequests:config.production?[]:null}},crossOriginEmbedderPolicy:false}));
app.use(express.json({limit:'128kb'}));
const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:5*1024*1024,files:1,fields:4}});
app.use('/api',rateLimit({windowMs:60000,limit:240,standardHeaders:'draft-8',legacyHeaders:false}));
const authLimit=rateLimit({windowMs:15*60000,limit:10,standardHeaders:'draft-8',legacyHeaders:false,message:{error:'Too many authentication attempts. Wait before trying again.'}});
const passwordResetRequestLimit=rateLimit({windowMs:15*60000,limit:5,standardHeaders:'draft-8',legacyHeaders:false});
const passwordResetCompleteLimit=rateLimit({windowMs:15*60000,limit:10,standardHeaders:'draft-8',legacyHeaders:false});
export const mailTransport=config.mail.enabled?nodemailer.createTransport({host:config.mail.host,port:config.mail.port,secure:config.mail.secure,auth:config.mail.user?{user:config.mail.user,pass:config.mail.password}:undefined,requireTLS:!config.mail.secure,tls:{minVersion:'TLSv1.2'},connectionTimeout:10000,greetingTimeout:10000,socketTimeout:15000}):null;
await fs.mkdir(config.files,{recursive:true,mode:0o700});
const publicDir=fileURLToPath(new URL('../public/',import.meta.url));
function sessionCookie(res,value,maxAge){res.cookie('coers_session',value,{httpOnly:true,secure:config.production,sameSite:'strict',path:'/',maxAge});}
app.use(async(req,res,next)=>{try{
 const raw=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('coers_session='))?.slice(14);
 if(raw&&/^[a-f0-9]{64}$/.test(raw)){const [rows]=await pool.execute('SELECT s.csrf,s.token_hash,u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.status=\'active\'',[digest(raw),Date.now()]);if(rows[0]){req.user=rows[0];req.csrf=rows[0].csrf;req.sessionHash=rows[0].token_hash;}}
 next();}catch(e){next(e);}});
function auth(req,res,next){if(!req.user)return next(new HttpError(401,'Please sign in.'));next();}
function admin(req,res,next){if(req.user?.role!=='admin')return next(new HttpError(403,'School personnel access is required.'));next();}
function csrf(req,res,next){try{ok(isAllowedOrigin(req.headers.origin,config.origin,config.production),403,'Request origin is not allowed.');ok(req.get('x-csrf-token')===req.csrf&&!!req.csrf,403,'Refresh this page and try again.');next();}catch(e){next(e);}}
async function newSession(c,res,userId){await c.execute('DELETE FROM sessions WHERE expires_at<?',[Date.now()]);const raw=token(),csrf=token();await c.execute('INSERT INTO sessions(token_hash,user_id,csrf,expires_at) VALUES(?,?,?,?)',[digest(raw),userId,csrf,Date.now()+8*3600000]);sessionCookie(res,raw,8*3600000);return csrf;}
const eventClients=new Set();
function publish(){for(const client of eventClients)client.write('data: update\n\n');}
app.use((req,res,next)=>{res.on('finish',()=>{if(!['GET','HEAD','OPTIONS'].includes(req.method)&&res.statusCode<400)publish();});next();});
app.get('/api/events',auth,(req,res)=>{
 res.set({'Content-Type':'text/event-stream','Cache-Control':'no-cache, no-transform','Connection':'keep-alive','X-Accel-Buffering':'no'});res.flushHeaders();eventClients.add(res);res.write(': connected\n\n');
 const expires=Date.now()+8*3600000;
 const interval=setInterval(()=>{if(Date.now()>expires)return res.end();res.write(': heartbeat\n\n');},15000);
 req.on('close',()=>{clearInterval(interval);eventClients.delete(res);});
});
app.get('/api/bootstrap',async(req,res)=>{const db=await transaction(db=>publicState(db,req.user));res.set('Cache-Control','no-store').json({db,session:req.user?{userId:req.user.id,role:req.user.role,mustChangePassword:!!req.user.must_change_password}:null,csrf:req.csrf||null});});
app.post('/api/auth/register',authLimit,async(req,res)=>{
 ok(isAllowedOrigin(req.headers.origin,config.origin,config.production),403,'Request origin is not allowed.');const mail=email(req.body.email),pw=password(req.body.pw),lrn=text(req.body.lrn||'',12);ok(!lrn||/^\d{12}$/.test(lrn),400,'LRN must be 12 digits.');const hashed=await hashPassword(pw);
 await transaction(async(db,c)=>{ok(!db.users.some(u=>u.email===mail)&&(!lrn||!db.learners.some(l=>l.lrn===lrn)),409,'Email or LRN is already registered.');const m=modelFor(db,0),id=m.nid(db,'u');db.users.push({id,email:mail,pw:hashed,role:'student',status:'active',must_change_password:0,created_at:m.now(),last_login:m.now()});db.learners.push({id:m.nid(db,'l'),user_id:id,lrn:lrn||null,psa_no:'',last_name:'',first_name:'',middle_name:'',ext_name:'',birthdate:'',sex:'',mother_tongue:'',religion:''});m.state.session.userId=id;m.notify(db,id,'Welcome to CAIS-OERS','Your account is ready. Start your enrollment form.');m.audit(db,'ACCOUNT_CREATED','users',id);return id;},async(id,c)=>{await newSession(c,res,id);});res.status(201).json({ok:true});});
app.post('/api/auth/login',authLimit,async(req,res)=>{
 ok(isAllowedOrigin(req.headers.origin,config.origin,config.production),403,'Request origin is not allowed.');const ident=text(req.body.ident||'',190).toLowerCase(),pw=typeof req.body.pw==='string'?req.body.pw:'';ok(pw.length<=128,400,'Password is too long.');ok(['student','admin'].includes(req.body.portal),400,'Invalid portal.');
 const [rows]=await pool.execute('SELECT u.* FROM users u LEFT JOIN learners l ON l.user_id=u.id WHERE u.email=? OR l.lrn=? LIMIT 1',[ident,ident]);const u=rows[0];const dummy='scrypt$00000000000000000000000000000000$'+'00'.repeat(64);const valid=await checkPassword(pw,u?.pw||dummy);ok(valid,401,'Invalid email/LRN or password.');ok(u.status==='active',403,'This account is disabled. Contact the school registrar.');ok(u.role===req.body.portal,403,u.role==='admin'?'This is a personnel account. Use the personnel sign-in page.':'This is a student account. Use the student sign-in page.');
 await transaction(async(db,c)=>{const current=db.users.find(x=>x.id===u.id);ok(current?.status==='active',401,'Account is unavailable.');current.last_login=new Date().toISOString();if(passwordHashNeedsUpgrade(current.pw))current.pw=await hashPassword(pw);const m=modelFor(db,u.id);m.audit(db,'LOGIN','users',u.id,req.body.portal+' portal');if(req.sessionHash)await c.execute('DELETE FROM sessions WHERE token_hash=?',[req.sessionHash]);await newSession(c,res,u.id);});res.json({ok:true});});
app.post('/api/auth/password-reset/request',passwordResetRequestLimit,async(req,res)=>{
 ok(isAllowedOrigin(req.headers.origin,config.origin,config.production),403,'Request origin is not allowed.');
 ok(mailTransport,503,'Password recovery is not configured. Please contact the school registrar.');
 const mail=email(req.body.email),[rows]=await pool.execute("SELECT id FROM users WHERE email=? AND role='student' AND status='active' LIMIT 1",[mail]);
 let emailJob=null;
 if(rows[0]){
  const raw=token(),now=Date.now(),expires=now+30*60000,hash=digest(raw);
  const issued=await transaction(async(db,c)=>{
   const user=db.users.find(u=>u.id===rows[0].id&&u.role==='student'&&u.status==='active');
   if(!user)return false;
   const [recent]=await c.execute('SELECT expires_at FROM password_reset_tokens WHERE user_id=? AND expires_at>? LIMIT 1',[user.id,now+29*60000]);
   if(recent[0])return false;
   await c.execute('DELETE FROM password_reset_tokens WHERE user_id=? OR expires_at<=?',[user.id,now]);
   await c.execute('INSERT INTO password_reset_tokens(token_hash,user_id,expires_at) VALUES(?,?,?)',[hash,user.id,expires]);
   return true;
  });
  if(!issued)return res.set('Cache-Control','no-store').status(202).json({ok:true,message:'If an active student account uses that email address, a password reset link will be sent.'});
  const resetUrl=new URL('/student/reset-password',config.origin);resetUrl.searchParams.set('token',raw);
  emailJob={hash,message:{from:config.mail.from,to:mail,subject:'Reset your CAIS-OERS password',text:`A password reset was requested for your CAIS-OERS account. Open this one-time link within 30 minutes to choose a new password:\n\n${resetUrl.href}\n\nIf you did not request this, you can ignore this message. Your password will not change.`,html:`<p>A password reset was requested for your CAIS-OERS account.</p><p><a href="${resetUrl.href}">Choose a new password</a>. This one-time link expires in 30 minutes.</p><p>If you did not request this, ignore this message. Your password will not change.</p>`}};
 }
 res.set('Cache-Control','no-store').status(202).json({ok:true,message:'If an active student account uses that email address, a password reset link will be sent.'});
 if(emailJob)setImmediate(()=>{void mailTransport.sendMail(emailJob.message).catch(async error=>{
  try{await pool.execute('DELETE FROM password_reset_tokens WHERE token_hash=?',[emailJob.hash]);}catch(cleanupError){console.error('Password reset token cleanup failed:',cleanupError.code||cleanupError.name);}
  console.error('Password reset email delivery failed:',error.code||error.name,error.responseCode||'');
 });});
});
app.post('/api/auth/password-reset/complete',passwordResetCompleteLimit,async(req,res)=>{
 ok(isAllowedOrigin(req.headers.origin,config.origin,config.production),403,'Request origin is not allowed.');
 const raw=text(req.body.token||'',64);ok(/^[a-f0-9]{64}$/.test(raw),400,'This reset link is invalid or expired. Request a new one.');
 const hash=digest(raw),now=Date.now(),[rows]=await pool.execute("SELECT t.user_id FROM password_reset_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.expires_at>? AND u.role='student' AND u.status='active' LIMIT 1",[hash,now]);
 ok(rows[0],400,'This reset link is invalid or expired. Request a new one.');
 const hashed=await hashPassword(password(req.body.password));
 await transaction(async(db,c)=>{
  const [valid]=await c.execute("SELECT t.user_id FROM password_reset_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.expires_at>? AND u.role='student' AND u.status='active' FOR UPDATE",[hash,Date.now()]);
  ok(valid[0],400,'This reset link is invalid or expired. Request a new one.');
  const user=db.users.find(u=>u.id===valid[0].user_id&&u.role==='student'&&u.status==='active');ok(user,400,'This reset link is invalid or expired. Request a new one.');
  user.pw=hashed;user.must_change_password=0;
  await c.execute('DELETE FROM password_reset_tokens WHERE user_id=?',[user.id]);
  await c.execute('DELETE FROM sessions WHERE user_id=?',[user.id]);
  modelFor(db,user.id).audit(db,'PASSWORD_RESET','users',user.id);
 });
 sessionCookie(res,'',0);
 res.set('Cache-Control','no-store').json({ok:true,message:'Your password has been updated. Sign in with your new password.'});
});
app.post('/api/auth/logout',auth,csrf,async(req,res)=>{await transaction(async(db,c)=>{modelFor(db,req.user.id).audit(db,'LOGOUT','users',req.user.id);await c.execute('DELETE FROM sessions WHERE token_hash=?',[req.sessionHash]);});sessionCookie(res,'',0);res.json({ok:true});});
app.post('/api/actions/:name',auth,csrf,async(req,res)=>{
 const result=await transaction(async(db,c)=>{const u=db.users.find(x=>x.id===req.user.id);ok(u?.status==='active',401,'Sign in again.');const result=await action(db,u,req.params.name,req.body);if(result?.revokeSessions)await c.execute('DELETE FROM sessions WHERE user_id=? AND token_hash<>?',[u.id,req.sessionHash]);return result;});res.json({ok:true,...result});});
app.post('/api/documents/:typeId',auth,csrf,upload.single('file'),async(req,res)=>{
 ok(req.user.role==='student',403,'Only learners can upload enrollment documents.');ok(req.file,400,'Choose a file.');const mime=inspectFile(req.file.buffer,req.file.originalname,req.file.mimetype);
 if(mime.startsWith('image/'))await sharp(req.file.buffer,{limitInputPixels:25000000}).metadata();
 const stored=token()+'.enc';let old;
 await fs.writeFile(path.join(config.files,stored),encrypt(req.file.buffer,config.key),{mode:0o600,flag:'wx'});
 try{await transaction(db=>{const m=modelFor(db,req.user.id),e=m.myEnrollment();ok(m.activeSy().is_open,409,'Enrollment is closed.');ok(e&&editable(e),409,'Save an editable enrollment draft before uploading.');const requirement=m.requiredDocs(e,m.myLearner().id).find(r=>r.type.id===Number(req.params.typeId));ok(requirement,400,'Invalid document requirement.');ok(!requirement.carried&&!requirement.doc?.verified,409,'This document has already been verified.');let d=requirement.doc;if(!d){d={id:m.nid(db,'dc'),enrollment_id:e.id,document_type_id:requirement.type.id};db.documents.push(d);}else old=d.stored_name;Object.assign(d,{learner_id:e.learner_id,original_name:path.basename(req.file.originalname).slice(0,255),stored_name:stored,mime,size:req.file.size,uploaded_at:m.now(),verified:0,verified_by:null,verified_at:null,remarks:''});m.audit(db,'DOCUMENT_UPLOADED','documents',d.id,requirement.type.name);});}catch(e){await fs.unlink(path.join(config.files,stored)).catch(()=>{});throw e;}if(old)await fs.unlink(path.join(config.files,old)).catch(()=>{});res.status(201).json({ok:true});});
app.get('/api/documents/:id/file',auth,async(req,res)=>{const d=await transaction(db=>{const d=db.documents.find(x=>x.id===Number(req.params.id));ok(d,404,'Document not found.');const e=db.enrollments.find(e=>e.id===d.enrollment_id),l=db.learners.find(l=>l.id===e.learner_id);ok(req.user.role==='admin'||l.user_id===req.user.id,403,'Access denied.');return d;});const bytes=decrypt(await fs.readFile(path.join(config.files,d.stored_name)),config.key);res.set('Cache-Control','private, no-store');res.type(d.mime);if(d.mime==='application/pdf')res.set('Content-Disposition','attachment; filename="document.pdf"');res.send(bytes);});
app.post('/api/media',auth,admin,csrf,upload.single('file'),async(req,res)=>{
 ok(!req.user.must_change_password,403,'Change your temporary password first.');ok(req.file,400,'Choose an image.');inspectFile(req.file.buffer,req.file.originalname,req.file.mimetype,true);const {data,info}=await sharp(req.file.buffer,{limitInputPixels:25000000}).rotate().resize({width:2000,withoutEnlargement:true}).jpeg({quality:85}).toBuffer({resolveWithObject:true});const stored=token()+'.enc';await fs.writeFile(path.join(config.files,stored),encrypt(data,config.key),{mode:0o600,flag:'wx'});let id;
 try{await transaction(db=>{const m=modelFor(db,req.user.id);id=m.nid(db,'md');db.media.push({id,stored_name:stored,original_name:path.basename(req.file.originalname).slice(0,255),mime:'image/jpeg',width:info.width,height:info.height,size:data.length,uploaded_at:m.now()});const slot=req.body.slot;if(slot){ok(['landing','dashboard'].includes(slot),400,'Invalid image slot.');let a=db.appearance.find(x=>x.slot===slot);if(!a){a={id:m.nid(db,'ap'),slot};db.appearance.push(a);}a.media_id=id;}m.audit(db,'IMAGE_UPLOADED','media',id,slot||'event');});}catch(e){await fs.unlink(path.join(config.files,stored)).catch(()=>{});throw e;}res.status(201).json({media:{id,data:'/media/'+id,original_name:req.file.originalname,width:info.width,height:info.height,stored_name:stored}});});
app.get('/media/:id',async(req,res)=>{const media=await transaction(db=>{const id=Number(req.params.id),m=db.media.find(x=>x.id===id);ok(m,404,'Image not found.');ok(req.user?.role==='admin'||db.appearance.some(a=>a.media_id===id)||db.campus_events.some(e=>e.image_id===id&&e.status==='published'),404,'Image not found.');return m;});res.type(media.mime).set('Cache-Control','private, max-age=60').send(decrypt(await fs.readFile(path.join(config.files,media.stored_name)),config.key));});
app.post('/api/reports/:format',auth,admin,csrf,async(req,res)=>{ok(!req.user.must_change_password,403,'Change your temporary password first.');ok(['csv','xlsx','pdf','lis'].includes(req.params.format),400,'Invalid report format.');const db=await transaction(db=>{const {rows}=report(db,req.body);modelFor(db,req.user.id).audit(db,'REPORT_EXPORTED','reports',null,req.params.format+' '+rows.length+' rows');return db;});await sendReport(res,db,req.params.format,req.body);});
app.get('/verify/:token',async(req,res)=>{
 ok(/^[a-f0-9]{64}$/.test(req.params.token),404,'Section code not found.');const result=await transaction(db=>{const q=db.qr_codes.find(q=>q.token===req.params.token),e=q&&db.enrollments.find(e=>e.id===q.enrollment_id&&e.status==='ENROLLED'),s=e&&db.sections.find(s=>s.id===e.section_id);ok(s,404,'Section code is no longer available.');return {section:s.name,grade:db.grade_levels.find(g=>g.id===e.grade_level_id)?.name,adviser:s.adviser,room:s.room,year:db.school_years.find(y=>y.id===e.school_year_id)?.label};});
 const escape=v=>String(v||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));res.set('Cache-Control','no-store').type('html').send(`<!doctype html><html><head><meta name="viewport" content="width=device-width"><title>CAIS Section Assignment</title><style>body{font:18px system-ui;background:#f3f2f2;color:#201e1d;max-width:650px;margin:50px auto;padding:24px}h1{border-top:10px solid #ec3013;padding-top:24px}dt{font-size:12px;text-transform:uppercase;margin-top:24px}dd{margin:4px 0;font-size:22px}</style></head><body><h1>CAIS-OERS</h1><p>Section assignment</p><dl>${Object.entries(result).map(([k,v])=>`<dt>${escape(k)}</dt><dd>${escape(v)}</dd>`).join('')}</dl><p>This page displays section information only.</p><a href="/">School portal</a></body></html>`);});
app.get('/health',async(req,res)=>{await pool.query('SELECT 1');res.json({status:'ok'});});
app.get('/privacy',(req,res)=>{
 res.set('Cache-Control','public, max-age=3600').type('html').send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>CAIS-OERS Privacy Notice</title><style>body{font:16px/1.55 Archivo,system-ui,sans-serif;background:#f3f2f2;color:#201e1d;max-width:760px;margin:40px auto;padding:24px}h1{border-top:8px solid #3f7d3b;padding-top:20px}footer{margin-top:32px;font-size:14px}</style></head><body><main><h1>CAIS-OERS Privacy Notice</h1><p>Capul Agro-Industrial School collects and processes learner, parent or guardian, and enrollment information for legitimate school enrollment, verification, DepEd reporting, section assignment, and official communication purposes under the Data Privacy Act of 2012 (Republic Act No. 10173).</p><h2>Information collected</h2><p>The system may collect identity details, birth and contact information, addresses, parent or guardian information, enrollment history, document uploads, status records, and audit records.</p><h2>Use and access</h2><p>Information is used only for authorized educational administration. Learner accounts cannot view another learner's records. Personnel access is role-controlled and logged. Documents are stored encrypted outside public web directories.</p><h2>Retention</h2><p>Records are retained according to applicable school and DepEd records schedules. Withdrawn or obsolete records are deleted or archived only through the authorized school registrar process.</p><h2>Rights and concerns</h2><p>Privacy requests, corrections, deletion concerns, and complaints should be directed to the school registrar or designated Data Protection Officer. Do not send sensitive documents by ordinary email.</p></main><footer><a href="/">Return to the school portal</a></footer></body></html>`);
});
app.use(express.static(publicDir,{index:false,dotfiles:'deny'}));
app.get(['/','/student/{*path}','/admin/{*path}','/staff/{*path}','/privacy'],(req,res)=>{res.set('Cache-Control','no-store').sendFile(path.join(publicDir,'app.html'));});
app.use((req,res)=>res.status(404).json({error:'Not found.'}));
app.use((err,req,res,next)=>{if(res.headersSent)return next(err);const duplicate=err.code==='ER_DUP_ENTRY';const status=err.status|| (err instanceof multer.MulterError?400:duplicate?409:500);if(status>=500)console.error('Request failed:',err.code||err.name,err.message);res.status(status).json({error:status===500?'The request could not be completed. Please try again.':duplicate?'This record already exists.':err.message,fields:err.fields});});
if(process.env.NODE_ENV!=='test'){
 try{
  await pool.query('SELECT id FROM write_lock WHERE id=1');
  app.listen(config.port,'0.0.0.0',()=>console.log(`CAIS-OERS listening on port ${config.port}`));
 }catch(error){
  console.error('CAIS-OERS cannot start: database connection or schema check failed:',error.code||error.name,error.message);
  await pool.end();
  process.exitCode=1;
 }
}
