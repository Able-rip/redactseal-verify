import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync,readFileSync,renameSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {auditBytes,MAX_BYTES} from '../lib/audit.mjs';
const cli=fileURLToPath(new URL('../bin/redactseal-verify.mjs',import.meta.url));
const fixtures=fileURLToPath(new URL('./fixtures/',import.meta.url));
const run=(args)=>spawnSync(process.execPath,[cli,...args],{encoding:'utf8',timeout:25000});
function report(path){
 const r=run(['--json',path]);assert.equal(r.stderr,'');const out=JSON.parse(r.stdout);
 assert.equal(out.exitCode,r.status);assert.equal(out.schema,'redactseal-verify/2');
 assert.equal(out.checks.length,9);assert.doesNotMatch(r.stdout,/POISON|PUBLICMARKER|password|synthetic.*marker|\.pdf/i);
 return out;
}
for(const [name,category] of [
 ['poison-01-under-black-box.pdf','coveredText'],
 ['poison-02-invisible-text-tr3.pdf','hiddenText'],
 ['poison-03-bookmarks-embedded.pdf','navigation'],
 ['poison-04-links-actions.pdf','notes'],
 ['poison-05-exif-image.pdf','imageDetails'],
 ['poison-06-metadata-form-alt.pdf','details'],
 ['poison-07-incremental-history.pdf','history'],
 ['poison-09-hidden-layer.pdf','layers'],
 ['indexed-orphan.pdf','orphanedObjects'],
]){
 test(name+' risk',()=>{const a=report(join(fixtures,name));assert.equal(a.exitCode,2);assert.equal(a.verdict,'RISK_DETECTED');assert.ok(a.checks.some(x=>x.category===category&&x.status==='flagged'));});
}
test('known supported clean xref table',()=>{const a=report(join(fixtures,'xref-01-table.pdf'));assert.equal(a.exitCode,0);assert.equal(a.verdict,'NO_RISK_DETECTED');assert.match(a.limitations[0],/Not a certificate/);});
for(const file of ['xref-13-qpdf-objectstream.pdf','xref-14-qpdf-linearized.pdf','xref-N01-startxref-invalid.pdf','aes-encrypted.pdf','over-page-cap.pdf']){
 test(file+' fail closed',()=>{const r=report(join(fixtures,file));assert.notEqual(r.exitCode,0);});
}
test('unknown path, malformed and over limit',()=>{
 const tmp=mkdtempSync(join(tmpdir(),'rs-aud-'));
 try{
  const missing=join(tmp,'PRIVATE-CANARY-NAME.pdf');const a=report(missing);assert.equal(a.exitCode,3);
  writeFileSync(missing,'not a PDF at all. PRIVATE-CANARY-NAME');assert.equal(report(missing).exitCode,3);
  assert.equal(auditBytes(new Uint8Array(MAX_BYTES+1)).exitCode,3);
  const r=run(['--json','--bogus',missing]);assert.equal(r.status,3);assert.doesNotMatch(r.stdout+r.stderr,/PRIVATE-CANARY-NAME/);
 }finally{rmSync(tmp,{recursive:true,force:true});}
});
test('batch risk outranks unknown and no source paths',()=>{
 const r=run(['--json',join(fixtures,'poison-01-under-black-box.pdf'),join(fixtures,'PRIVATE-CANARY-NAME.pdf')]);
 assert.equal(r.status,2);const a=JSON.parse(r.stdout);assert.equal(a.exitCode,2);assert.equal(a.reports.length,2);assert.equal(a.reports[1].exitCode,3);assert.doesNotMatch(r.stdout+r.stderr,/PRIVATE-CANARY-NAME/);
});
test('default output explicitly states scope/limitation',()=>{
 const r=run([join(fixtures,'xref-01-table.pdf')]);assert.equal(r.status,0);assert.match(r.stdout,/NO_RISK_DETECTED/);assert.match(r.stdout,/Not a certificate/);assert.doesNotMatch(r.stdout,/xref-01-table/);
});

test('format json aliases preserve existing results and exit codes',()=>{
 for(const file of ['xref-01-table.pdf','poison-01-under-black-box.pdf','aes-encrypted.pdf']){
  const path=join(fixtures,file),prior=run(['--json',path]);
  for(const flag of [['--format','json'],['--format=json']]){
   const result=run([...flag,path]);assert.equal(result.status,prior.status);
   assert.equal(result.stderr,'');assert.equal(result.stdout,prior.stdout);
  }
  assert.equal(run(['--format','text',path]).stdout,run([path]).stdout);
 }
});
test('invalid, absent, or contradictory format refuses the input',()=>{
 const path=join(fixtures,'xref-01-table.pdf');
 for(const flags of [['--format'],['--format','xml'],['--format='],['--json','--format','text'],['--format=json','--format=text']]){
  const r=run([...flags,path]);assert.equal(r.status,3);assert.equal(r.stderr,'');assert.doesNotMatch(r.stdout,/xref-01-table/);
 }
});
