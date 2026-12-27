import {spawnSync} from 'node:child_process';
import {openSync,fstatSync,readSync,closeSync,constants} from 'node:fs';
import {fileURLToPath} from 'node:url';

const worker=fileURLToPath(new URL('./worker.cjs',import.meta.url));
export const MAX_BYTES=24*1024*1024;
export const findings=Object.freeze(['hiddenText','coveredText','imageDetails','details','notes','navigation','layers','history','orphanedObjects']);
const allowed=new Set(findings);
export function boundedResult(status,riskCategories=[]){
  const valid=[...new Set(riskCategories)].filter(x=>allowed.has(x));
  const risk=valid.length>0;
  const verdict=risk?'RISK_DETECTED':status==='ok'?'NO_RISK_DETECTED':'UNKNOWN';
  return {
    schema:'redactseal-verify/2',
    scope:'bounded-local-structural-and-content-stream-triage',
    verdict,
    exitCode:risk?2:status==='ok'?0:3,
    riskCategoryCount:valid.length,
    checks:findings.map(category=>({category,status:valid.includes(category)?'flagged':status==='ok'?'not_detected':'not_completed'})),
    limitations:[
      'Heuristic PDF triage only. Not a certificate of safe or complete redaction.',
      'No original-to-export matching, OCR, classification of visible PII, or pixel-level redaction verification.',
      'Complex transforms, fonts, overlays, images or unsupported encodings may evade detection.',
      'Limits: 24 MiB, 100 pages; unprocessable, oversized, encrypted or timed-out inputs are unknown.',
      'A zero-risk result requires a complete supported indexed-object reachability check; unsupported index layouts are unknown.',
    ]
  };
}
/** Same bounded core in a child process; no file path, content or logs forwarded.
 * Caller keeps ownership of input and should discard/clear it after use. */
export function auditBytes(input){
  if(!(input instanceof Uint8Array)||input.length<16||input.length>MAX_BYTES)return boundedResult('unavailable');
  try{
    const env=process.platform==='win32'&&process.env.SystemRoot?{SystemRoot:process.env.SystemRoot}:{};
    const child=spawnSync(process.execPath,['--max-old-space-size=256',worker],{input,encoding:'utf8',timeout:15000,killSignal:'SIGKILL',maxBuffer:16384,stdio:['pipe','pipe','ignore'],env,windowsHide:true});
    if(child.error||child.status!==0||child.signal||typeof child.stdout!=='string')return boundedResult('unavailable');
    const r=JSON.parse(child.stdout);
    if((r?.status==='ok'||r?.status==='partial')&&Array.isArray(r.findings)&&r.findings.length<=findings.length&&r.findings.every(x=>allowed.has(x)))return boundedResult(r.status,r.findings);
  }catch{/* Never emit source or parser diagnostics. */}
  return boundedResult('unavailable');
}
/** Read only a bounded regular file. Do not pass its path to parser subprocess. */
export function auditFile(file){
  let fd,buf;
  try{
    fd=openSync(file,constants.O_RDONLY|(constants.O_NONBLOCK??0));
    const stat=fstatSync(fd);
    if(!stat.isFile()||stat.size<16||stat.size>MAX_BYTES)return boundedResult('unavailable');
    buf=Buffer.alloc(stat.size);let offset=0;
    while(offset<buf.length){const n=readSync(fd,buf,offset,buf.length-offset,offset);if(!n)return boundedResult('unavailable');offset+=n;}
    // Abort rather than audit truncated/growing files.
    const after=fstatSync(fd);
    if(after.size!==stat.size||after.mtimeMs!==stat.mtimeMs||after.ctimeMs!==stat.ctimeMs)return boundedResult('unavailable');
    return auditBytes(buf);
  }catch{return boundedResult('unavailable');}
  finally{if(fd!==undefined)try{closeSync(fd);}catch{};buf?.fill(0);}
}
