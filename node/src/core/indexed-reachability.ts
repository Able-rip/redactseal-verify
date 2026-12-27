// Supplementary, deliberately bounded current-xref graph check. Unknown is not
// clean. No content values or object refs leave this API. No stream decoding
// beyond the existing strict xref guard; actual PDF parser supplies graph edges.
import {PDFArray,PDFBool,PDFContext,PDFDict,PDFDocument,PDFHexString,PDFName,PDFNull,PDFNumber,PDFObject,PDFObjectParser,PDFRef,PDFStream,PDFString} from '@cantoo/pdf-lib';
import {inspectXrefIntegrity} from './pdf-xref-guard';
export type IndexedReachabilityResult={status:'ok';indexed:number;reachable:number;orphanCount:number}|{status:'unknown';reason:'invalid-or-unproven'|'unsupported-index-layout'|'protected-document'|'budget-exceeded'};
const unknown=(reason:Extract<IndexedReachabilityResult,{status:'unknown'}>['reason']):IndexedReachabilityResult=>({status:'unknown',reason});
const MAX_BYTES=24*1024*1024,MAX_OBJECTS=50_000,MAX_GRAPH_STEPS=250_000,MAX_DEPTH=128;
const name=(s:string)=>PDFName.of(s);
const isWS=(x:number)=>[0,9,10,12,13,32].includes(x);
class Cursor{
 pos=0; constructor(readonly b:Uint8Array){}
 ws(){while(this.pos<this.b.length&&isWS(this.b[this.pos]))this.pos++}
 token(s:string){this.ws();for(let i=0;i<s.length;i++)if(this.b[this.pos+i]!==s.charCodeAt(i))return false;if(!isWS(this.b[this.pos+s.length]))return false;this.pos+=s.length;return true}
 int(){this.ws();let n=0,j=0;while(this.b[this.pos]>=48&&this.b[this.pos]<=57){n=n*10+this.b[this.pos++]-48;if(++j>10||!Number.isSafeInteger(n))throw Error('index')};if(!j||!isWS(this.b[this.pos]))throw Error('index');return n}
}
class TrailerParser extends PDFObjectParser{
 static at(b:Uint8Array,n:number){const context=PDFContext.create();const base=PDFObjectParser.forBytes(b,context);const stream=(base as unknown as {bytes:ConstructorParameters<typeof PDFObjectParser>[0]}).bytes;const p=new TrailerParser(stream,context);p.bytes.moveTo(n);return p}
 end(){return this.bytes.offset()}
}
const refKey=(r:PDFRef)=>`${r.objectNumber}:${r.generationNumber}`;
const sameRef=(a:unknown,b:unknown)=>a instanceof PDFRef&&b instanceof PDFRef&&refKey(a)===refKey(b);
/** Only a single, traditional xref table with restricted trailer and exact
 * parser enumeration correspondence qualifies. Guard already validates real
 * object boundaries and offsets. Extra tables, history, hybrid/object streams,
 * linearization, protection, dangling refs or unsupported values => unknown. */
export async function inspectIndexedReachability(bytes:Uint8Array):Promise<IndexedReachabilityResult>{
 if(!(bytes instanceof Uint8Array)||bytes.length<16||bytes.length>MAX_BYTES)return unknown('budget-exceeded');
 try{
  const integrity=inspectXrefIntegrity(bytes);
  if(integrity.history)return unknown('unsupported-index-layout');
  // Locate the actual anchored footer on a small tail only; the strict guard
  // has already validated the corresponding physical xref/object boundaries.
  const tail=new TextDecoder('latin1').decode(bytes.subarray(Math.max(0,bytes.length-4096)));
  const footer=/startxref[\t\r\n ]+([0-9]{1,10})[\t\r\n ]+%%EOF[\t\r\n ]*$/.exec(tail);
  if(!footer)return unknown('unsupported-index-layout');
  const offset=Number(footer[1]);if(!Number.isSafeInteger(offset)||offset<5||offset>=bytes.length)return unknown('invalid-or-unproven');
  const c=new Cursor(bytes);c.pos=offset;if(!c.token('xref'))return unknown('unsupported-index-layout');
  const indexed=new Set<string>(),ids=new Set<number>();
  while(!c.token('trailer')){
   const first=c.int(),count=c.int();if(count<1||first+count>MAX_OBJECTS||ids.size+count>MAX_OBJECTS)return unknown('budget-exceeded');
   for(let n=0;n<count;n++){
    const id=first+n,a=c.int(),g=c.int();if(ids.has(id)||g>65535)return unknown('invalid-or-unproven');ids.add(id);c.ws();const flag=bytes[c.pos++];if(!isWS(bytes[c.pos])||(flag!==102&&flag!==110))return unknown('invalid-or-unproven');
    if(flag===110){if(id===0||a<5||a>=offset)return unknown('invalid-or-unproven');indexed.add(`${id}:${g}`)}
   }
  }
  c.ws();const parser=TrailerParser.at(bytes,c.pos),trailer=parser.parseObject();c.pos=parser.end();if(!(trailer instanceof PDFDict))return unknown('invalid-or-unproven');
  if(trailer.has(name('Encrypt')))return unknown('protected-document');
  if(trailer.keys().some(k=>!['Size','Root','Info','ID'].includes(k.decodeText())))return unknown('unsupported-index-layout');
  if(!c.token('startxref')||c.int()!==offset)return unknown('invalid-or-unproven');c.ws();const actualFooter=bytes.length-tail.length+footer.index;if(c.pos!==actualFooter+'startxref'.length+footer[0].slice('startxref'.length).indexOf('%%EOF'))return unknown('invalid-or-unproven');
  const size=trailer.get(name('Size')),root=trailer.get(name('Root')),info=trailer.get(name('Info')),id=trailer.get(name('ID'));
  if(!(size instanceof PDFNumber)||!Number.isSafeInteger(size.asNumber())||size.asNumber()!==ids.size||!ids.has(0)||[...ids].some(i=>i>=size.asNumber())||!(root instanceof PDFRef)||(info!==undefined&&!(info instanceof PDFRef)))return unknown('invalid-or-unproven');
  if(id!==undefined&&(!(id instanceof PDFArray)||id.size()!==2||id.asArray().some(x=>!(x instanceof PDFHexString)&&!(x instanceof PDFString))))return unknown('unsupported-index-layout');
  const pdf=await PDFDocument.load(bytes,{ignoreEncryption:false,updateMetadata:false,throwOnInvalidObject:true});
  if(pdf.isEncrypted)return unknown('protected-document');const ctx=pdf.context;
  if(!sameRef(root,ctx.trailerInfo.Root)||(info!==undefined?!sameRef(info,ctx.trailerInfo.Info):ctx.trailerInfo.Info!==undefined)||ctx.trailerInfo.Encrypt!==undefined||ctx.trailerInfo.Size?.asNumber()!==size.asNumber())return unknown('invalid-or-unproven');
  const objects=ctx.enumerateIndirectObjects(),table=new Map<string,PDFObject>();
  if(objects.length!==indexed.size)return unknown('invalid-or-unproven');
  for(const [ref,o] of objects){const key=refKey(ref);if(!indexed.has(key)||table.has(key))return unknown('invalid-or-unproven');table.set(key,o);
   const dict=o instanceof PDFStream?o.dict:o instanceof PDFDict?o:undefined;
   if(dict&&(dict.has(name('Linearized'))||[name('XRef'),name('ObjStm')].includes(dict.get(name('Type')) as PDFName)))return unknown('unsupported-index-layout');
  }
  const catalog=table.get(refKey(root));if(!(catalog instanceof PDFDict)||catalog.get(name('Type'))!==name('Catalog'))return unknown('invalid-or-unproven');
  if(info!==undefined&&!(table.get(refKey(info as PDFRef)) instanceof PDFDict))return unknown('invalid-or-unproven');
  const visited=new Set<string>(),todo:{o:PDFObject;d:number}[]=[{o:root,d:0}];if(info)todo.push({o:info,d:0});let work=0;
  while(todo.length){if(++work>MAX_GRAPH_STEPS||todo.length>MAX_GRAPH_STEPS)return unknown('budget-exceeded');const {o,d}=todo.pop()!;if(d>MAX_DEPTH)return unknown('budget-exceeded');
   if(o instanceof PDFRef){const key=refKey(o);if(visited.has(key))continue;const value=table.get(key);if(!value)return unknown('invalid-or-unproven');visited.add(key);todo.push({o:value,d:d+1});continue;}
   if(o instanceof PDFStream){todo.push({o:o.dict,d:d+1});continue;}
   if(o instanceof PDFDict){for(const [,v] of o.entries())todo.push({o:v,d:d+1});continue;}
   if(o instanceof PDFArray){for(const v of o.asArray())todo.push({o:v,d:d+1});continue;}
   if(o===PDFNull||o instanceof PDFName||o instanceof PDFBool||o instanceof PDFNumber||o instanceof PDFString||o instanceof PDFHexString)continue;
   return unknown('invalid-or-unproven');
  }
  return {status:'ok',indexed:indexed.size,reachable:visited.size,orphanCount:indexed.size-visited.size};
 }catch{return unknown('invalid-or-unproven')}
}
