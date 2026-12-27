import {readFileSync} from 'node:fs';
import {inspectLocalPdf} from './core/craft-local-check';
import {maxCheckBytes} from './core/craft-local-check-contract';
import {inspectIndexedReachability} from './core/indexed-reachability';
// Parser diagnostics are not an audit artifact: never relay arbitrary text.
console.log=console.info=console.warn=console.error=console.debug=()=>{};
void (async()=>{try {
  const input=readFileSync(0);
  if(input.length<16||input.length>maxCheckBytes){process.stdout.write('{"status":"unavailable"}');}
  else {try{
    const result=await inspectLocalPdf(new Blob([input]));
    if(result.status!=='ok'){process.stdout.write('{"status":"unavailable"}');return;}
    const reachability=await inspectIndexedReachability(input);
    const findings=[...result.findings,...(reachability.status==='ok'&&reachability.orphanCount>0?['orphanedObjects']:[])];
    // A positive heuristic remains actionable on an unproven graph; but
    // a negative result on any unsupported graph can never pass.
    process.stdout.write(JSON.stringify({status:reachability.status==='ok'?'ok':'partial',findings}));
  }finally{input.fill(0);}}
} catch {process.stdout.write('{"status":"unavailable"}');}})();
