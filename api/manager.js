const {Pool}=require('pg');
const {randomBytes,randomUUID,createHash,scryptSync,timingSafeEqual}=require('node:crypto');
const pool=process.env.MAPOMPO_DATABASE_URL?new Pool({connectionString:process.env.MAPOMPO_DATABASE_URL,max:2,connectionTimeoutMillis:8000}):null;
const hash=s=>createHash('sha256').update(s).digest('hex');
const sessionHash=s=>hash(process.env.MAPOMPO_MANAGER_HASH+':'+s);
const fail=(status,message)=>Object.assign(new Error(message),{status});
const kinds=['loan','salary','payroll','repayment'];
function str(v,max=150,required=true){if(typeof v!=='string')throw fail(400,'Invalid text field');v=v.trim();if((required&&!v)||v.length>max)throw fail(400,'Complete all required fields within the allowed length.');return v;}
function num(v,min=0,max=100000000){if(typeof v!=='number'&&typeof v!=='string'||String(v).trim()==='')throw fail(400,'Enter a valid amount.');const n=Number(v);if(!Number.isFinite(n)||n<min||n>max||Math.abs(n*100-Math.round(n*100))>0.0001)throw fail(400,'Enter a valid amount (maximum two decimals).');return Math.round(n*100)/100;}
function date(v){if(typeof v!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(v)||!Number.isFinite(Date.parse(v))||new Date(v).toISOString().slice(0,10)!==v)throw fail(400,'Enter a valid date.');return v;}
function one(v,values){if(!values.includes(v))throw fail(400,'Invalid selection.');return v;}
function id(v){if(typeof v!=='string'||!(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v)))throw fail(400,'Invalid record reference.');return v;}
function clean(kind,d){if(!d||typeof d!=='object')throw fail(400,'Invalid record');const name=kind==='repayment'?undefined:str(d.name);
if(kind==='loan'){const status=one(d.status,['Pending','Approved','Declined']);const amount=num(d.amount,1,8000);const term=num(d.term,1,365);if(!Number.isInteger(term))throw fail(400,'Term must be whole days.');const decision=str(d.decision||'',500,false);if(status!=='Pending'&&!decision)throw fail(400,'Record the manager decision reason.');return {name,contact:str(d.contact||'',80,false),amount,term,date:date(d.date),dueDate:date(d.dueDate),status,decision,totalDue:num(d.totalDue||0,0),notes:str(d.notes||'',500,false)};}
if(kind==='salary'){const gross=num(d.gross),net=num(d.net);if(net>gross)throw fail(400,'Net pay cannot exceed gross pay.');return {name,employer:str(d.employer),date:date(d.date),period:str(d.period,80),gross,net,nextPay:date(d.nextPay),status:one(d.status,['Unverified','Verified','Rejected']),reference:str(d.reference||'',150,false),notes:str(d.notes||'',500,false)};}
if(kind==='payroll'){const gross=num(d.gross),deductions=num(d.deductions);if(deductions>gross)throw fail(400,'Deductions cannot exceed gross pay.');return {name,employeeRef:str(d.employeeRef,80),period:str(d.period,80),date:date(d.date),gross,deductions,net:Math.round((gross-deductions)*100)/100,status:one(d.status,['Draft','Scheduled','Paid']),notes:str(d.notes||'',500,false)};}
return {loanId:id(d.loanId),amount:num(d.amount,0.01),date:date(d.date),reference:str(d.reference,100),notes:str(d.notes||'',500,false)};}
function cookie(res,value,max){res.setHeader('Set-Cookie','__Host-mapompo='+value+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+max);}
async function session(req){const m=(req.headers.cookie||'').match(/(?:^|; )__Host-mapompo=([a-f0-9]{64})(?:;|$)/);if(!m)return null;const token=sessionHash(m[1]);const r=await pool.query('SELECT token_hash FROM manager_sessions WHERE token_hash=$1 AND expires_at>now()',[token]);return r.rowCount?token:null;}
module.exports=async(req,res)=>{
res.setHeader('Cache-Control','private, no-store, max-age=0');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Robots-Tag','noindex, nofollow');
const out=(status,body)=>res.status(status).json(body);
if(req.method!=='POST')return out(405,{error:'POST required'});
const origin=req.headers.origin,host=req.headers.host;if(!origin||origin!=='https://'+host||req.headers['sec-fetch-site']==='cross-site')return out(403,{error:'Origin rejected'});
if(!String(req.headers['content-type']||'').startsWith('application/json'))return out(415,{error:'JSON required'});
if(!pool||!process.env.MAPOMPO_MANAGER_HASH)return out(503,{error:'Manager service not configured'});
try{
let b=req.body;if(typeof b==='string')b=JSON.parse(b);if(!b||typeof b!=='object'||JSON.stringify(b).length>18000)throw fail(400,'Invalid request');
if(b.action==='login'){
const bucket=hash(String(req.headers['x-vercel-forwarded-for']||req.headers['x-forwarded-for']||'global').split(',')[0].trim());
const limit=await pool.query("INSERT INTO login_limits(bucket,attempts,expires_at) VALUES($1,1,now()+interval '15 minutes') ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN login_limits.expires_at<now() THEN 1 ELSE login_limits.attempts+1 END, expires_at=CASE WHEN login_limits.expires_at<now() THEN now()+interval '15 minutes' ELSE login_limits.expires_at END RETURNING attempts",[bucket]);
if(limit.rows[0].attempts>8)return out(429,{error:'Too many attempts. Try again in 15 minutes.'});
const [salt,hex]=process.env.MAPOMPO_MANAGER_HASH.split(':');const expected=Buffer.from(hex,'hex');
const password=typeof b.password==='string'&&b.password.length<=256?b.password:'';
const candidate=scryptSync(password,salt,32);
if(b.username!=='manager'||expected.length!==32||!timingSafeEqual(candidate,expected))return out(401,{error:'Invalid manager credentials'});
const token=randomBytes(32).toString('hex');
await pool.query("INSERT INTO manager_sessions(token_hash,expires_at) VALUES($1,now()+interval '8 hours')",[sessionHash(token)]);
await pool.query('INSERT INTO manager_audit(action) VALUES($1)',['Manager login']);
cookie(res,token,28800);return out(200,{ok:true});}
const token=await session(req);if(!token)return out(401,{error:'Manager login required'});
if(b.action==='logout'){await pool.query('DELETE FROM manager_sessions WHERE token_hash=$1',[token]);cookie(res,'',0);return out(200,{ok:true});}
if(b.action==='list'){const records=await pool.query('SELECT id,kind,data,created_at,updated_at FROM manager_records ORDER BY created_at DESC');const audit=await pool.query('SELECT action,kind,record_id,detail,created_at FROM manager_audit ORDER BY id DESC LIMIT 100');return out(200,{records:records.rows,audit:audit.rows,avatar:process.env.MAPOMPO_MANAGER_AVATAR?'data:image/webp;base64,'+process.env.MAPOMPO_MANAGER_AVATAR:null});}
if(b.action==='save'){
const kind=one(b.kind,kinds),data=clean(kind,b.data),recordId=b.id?id(b.id):randomUUID();const client=await pool.connect();
try{await client.query('BEGIN');
const old=(await client.query('SELECT kind,data FROM manager_records WHERE id=$1 FOR UPDATE',[recordId])).rows[0];if(b.id&&(!old||old.kind!==kind))throw fail(404,'Record not found');if(old&&kind==='repayment')throw fail(400,'Recorded repayments cannot be edited. Contact support for correction.');
if(kind==='loan'&&data.status==='Approved'&&data.totalDue<data.amount)throw fail(400,'Enter agreed total repayment, at least the principal.');
if(kind==='loan'&&old&&old.data.status==='Approved'&&data.status!=='Approved'&&(await client.query("SELECT 1 FROM manager_records WHERE kind='repayment' AND data->>'loanId'=$1 LIMIT 1",[recordId])).rowCount)throw fail(400,'Cannot change approval on a loan with recorded repayments.');
if(kind==='loan'&&old&&data.status==='Approved'){const paid=Number((await client.query("SELECT coalesce(sum((data->>'amount')::numeric),0) AS paid FROM manager_records WHERE kind='repayment' AND data->>'loanId'=$1",[recordId])).rows[0].paid);if(data.totalDue<paid)throw fail(400,'Total due cannot be below recorded payments.');}
if(kind==='repayment'){const loan=(await client.query("SELECT data FROM manager_records WHERE kind='loan' AND id=$1 FOR UPDATE",[data.loanId])).rows[0];if(!loan||loan.data.status!=='Approved')throw fail(400,'Choose an approved loan.');const paid=Number((await client.query("SELECT coalesce(sum((data->>'amount')::numeric),0) AS paid FROM manager_records WHERE kind='repayment' AND data->>'loanId'=$1",[data.loanId])).rows[0].paid);if(Math.round((paid+data.amount)*100)>Math.round(loan.data.totalDue*100))throw fail(400,'Payment exceeds outstanding balance.');}
if(old)await client.query('UPDATE manager_records SET data=$2,updated_at=now() WHERE id=$1',[recordId,JSON.stringify(data)]);else await client.query('INSERT INTO manager_records(id,kind,data) VALUES($1,$2,$3)',[recordId,kind,JSON.stringify(data)]);
await client.query('INSERT INTO manager_audit(action,record_id,kind,detail) VALUES($1,$2,$3,$4)',[old?'Updated':'Created',recordId,kind,JSON.stringify({previousStatus:old?.data?.status||null,status:data.status||null})]);await client.query('COMMIT');return out(200,{ok:true,id:recordId});
}catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}}
return out(400,{error:'Unknown action'});
}catch(e){if(!e.status)console.error('Manager API failure',e.code||e.name);return out(e.status||500,{error:e.status?e.message:'Manager service temporarily unavailable'});}
};