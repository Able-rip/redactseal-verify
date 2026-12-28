#!/usr/bin/env node
import {auditFile,boundedResult} from '../lib/audit.mjs';
const args=process.argv.slice(2),files=[];let format=null,stop=false,invalid=false;
function selectFormat(value){if(value!=='json'&&value!=='text'){invalid=true;return;}if(format!==null&&format!==value){invalid=true;return;}format=value;}
if(args.length===1&&(args[0]==='--help'||args[0]==='-h')){
  console.log('Usage: redactseal-verify [--json | --format json | --format text] [--] FILE.pdf [MORE.pdf ...]\nRead-only local PDF risk triage. Exit 0: no risk detected in supported checks; 2: risk detected; 3: unknown/input error. Not redaction certification.');
  process.exit(0);
}
if(args.length===1&&args[0]==='--version'){console.log('0.2.0-rc.3');process.exit(0);}
for(let i=0;i<args.length;i++){
  const a=args[i];
  if(!stop&&a==='--'){stop=true;continue;}
  if(!stop&&a==='--json'){selectFormat('json');continue;}
  if(!stop&&a==='--format'){selectFormat(args[++i]);continue;}
  if(!stop&&a.startsWith('--format=')){selectFormat(a.slice(9));continue;}
  if(!stop&&a.startsWith('-')){invalid=true;continue;}
  files.push(a);
}
// File paths, PII, filenames, hashes and errors are deliberately omitted.
const reports=invalid||files.length<1||files.length>50?[boundedResult('unavailable')]:files.map(auditFile);
const code=reports.some(r=>r.exitCode===2)?2:reports.some(r=>r.exitCode===3)?3:0;
const aggregate=reports.length===1?reports[0]:{schema:'redactseal-verify/batch/2',exitCode:code,reports:reports.map((r,i)=>({item:i+1,...r}))};
if(format==='json')console.log(JSON.stringify(aggregate));
else for(const [i,r] of reports.entries()){
  console.log('RedactSeal Verify — local PDF risk triage'+(reports.length>1?' · item '+(i+1):''));
  for(const check of r.checks)console.log('['+check.status.toUpperCase()+'] '+check.category);
  console.log('Result: '+r.verdict+' ('+r.riskCategoryCount+' flagged categories, exit '+r.exitCode+')');
  for(const limitation of r.limitations)console.log('Limit: '+limitation);
}
process.exitCode=code;
