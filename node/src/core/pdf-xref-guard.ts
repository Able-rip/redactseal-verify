// Inspect actual indirect-object boundaries and revision references, not regex
// matches within strings/streams. Only finite, understood structures may return
// clean; malformed offsets and unsupported xref layout fail closed.
import {PDFArray,PDFContext,PDFDict,PDFName,PDFNumber,PDFObject,PDFObjectParser,PDFRawStream,PDFRef} from '@cantoo/pdf-lib';
import {Unzlib} from 'fflate';
type Entry={id:number;type:number;a:number;b:number};
type Section={offset:number;dict:PDFDict;entries:Entry[];stream:boolean;firstEntry?:number;firstEntryStart?:number};
type ObjectInfo={id:number;gen:number;offset:number;members?:number[];scalar?:number;length?:number|PDFRef;streamBytes?:number;end:number;kind?:string};
type Marker={target:number;start:number;end:number};
const name=(s:string)=>PDFName.of(s);
const integer=(x:unknown)=>{if(!(x instanceof PDFNumber)||!Number.isSafeInteger(x.asNumber())||x.asNumber()<0)throw Error('Invalid xref integer');return x.asNumber()};
const optional=(d:PDFDict,k:string)=>d.has(name(k))?integer(d.get(name(k))):undefined;
const array=(d:PDFDict,k:string)=>{const a=d.get(name(k));if(!(a instanceof PDFArray))throw Error('Invalid xref array');return Array.from({length:a.size()},(_,i)=>integer(a.get(i)))};
const ws=(c:number)=>c===0||c===9||c===10||c===12||c===13||c===32;
const delim=(c:number)=>!Number.isFinite(c)||ws(c)||[40,41,60,62,91,93,123,125,47,37].includes(c);
const text=(b:Uint8Array)=>new TextDecoder('latin1').decode(b);
const limit=500000;
function requireGuard(ok:unknown):asserts ok {if(!ok)throw Error('Inconsistent PDF index')}
class Cursor{
  pos=0;
  constructor(readonly b:Uint8Array){}
  at(s:string){if(this.pos+s.length>this.b.length)return false;for(let i=0;i<s.length;i++)if(this.b[this.pos+i]!==s.charCodeAt(i))return false;return true}
  take(s:string){requireGuard(this.at(s)&&delim(this.b[this.pos+s.length]));this.pos+=s.length}
  spaces(){while(ws(this.b[this.pos]))this.pos++}
  skip(){for(;;){this.spaces();if(this.b[this.pos]!==37||this.at('%%EOF'))return;while(this.pos<this.b.length&&this.b[this.pos]!==10&&this.b[this.pos]!==13)this.pos++}}
  number(){this.skip();const start=this.pos;while(this.b[this.pos]>=48&&this.b[this.pos]<=57)this.pos++;requireGuard(this.pos>start&&delim(this.b[this.pos]));const v=Number(text(this.b.subarray(start,this.pos)));requireGuard(Number.isSafeInteger(v));return v}
}
// Bound inflated xref/object stream bytes before the lenient full PDF parser
// runs. Feed small compressed chunks so one synchronous emission cannot
// decompress a whole attacker-controlled 24 MiB payload into RAM.
const maxIndexDecoded=24*1024*1024;
function boundedDecode(o:PDFRawStream,max:number,budget:{remaining:number}):Uint8Array{
  max=Math.min(max,budget.remaining);
  const raw=o.contents,filter=o.dict.get(name('Filter'));
  if(filter===undefined){requireGuard(raw.length<=max);budget.remaining-=raw.length;return raw}
  // Unusual/chained filters are explicitly unsupported by this triage guard.
  // No silent fallback through a decoder without a memory ceiling.
  let flate=filter===name('FlateDecode');
  if(filter instanceof PDFArray)flate=filter.size()===1&&filter.get(0)===name('FlateDecode');
  requireGuard(flate&&raw.length>0);
  const parts:Uint8Array[]=[];let total=0;
  const inflater=new Unzlib((chunk)=>{total+=chunk.length;requireGuard(total<=max);parts.push(chunk)});
  for(let i=0;i<raw.length;i+=1024)inflater.push(raw.subarray(i,i+1024),i+1024>=raw.length);
  const result=new Uint8Array(total);let p=0;for(const part of parts){result.set(part,p);p+=part.length};budget.remaining-=total;return result;
}
// pdf-lib decodes compression filters but not PNG/TIFF predictor bytes.
// Xref rows use byte samples; accept standard predictor layout only.
function xrefRows(o:PDFRawStream,count:number,stride:number,budget:{remaining:number}):Uint8Array{
  const compressed=boundedDecode(o,count*(stride+1),budget);
  let params=o.dict.get(name('DecodeParms'));
  if(params instanceof PDFArray){
    const last=params.get(params.size()-1);
    for(let i=0;i<params.size()-1;i++){const x=params.get(i);requireGuard(!(x instanceof PDFDict)||!x.has(name('Predictor')))}
    params=last;
  }
  if(!(params instanceof PDFDict))return compressed;
  const pred=optional(params,'Predictor')??1;
  if(pred===1)return compressed;
  const colors=optional(params,'Colors')??1,bits=optional(params,'BitsPerComponent')??8,cols=optional(params,'Columns')??1;
  requireGuard(colors>0&&bits===8&&cols*colors===stride);
  if(pred===2){
    requireGuard(compressed.length===count*stride);
    const out=compressed.slice();
    for(let y=0;y<count;y++)for(let i=colors;i<stride;i++)out[y*stride+i]=(out[y*stride+i]+out[y*stride+i-colors])&255;
    return out;
  }
  requireGuard(pred>=10&&pred<=15&&compressed.length===count*(stride+1));
  const out=new Uint8Array(count*stride);
  const paeth=(a:number,b:number,c:number)=>{const p=a+b-c,pa=Math.abs(p-a),pb=Math.abs(p-b),pc=Math.abs(p-c);return pa<=pb&&pa<=pc?a:pb<=pc?b:c};
  for(let y=0;y<count;y++){
    const filter=compressed[y*(stride+1)];requireGuard(filter<=4);
    for(let i=0;i<stride;i++){
      const p=y*stride+i,a=i>=colors?out[p-colors]:0,b=y?out[p-stride]:0,c=y&&i>=colors?out[p-stride-colors]:0;
      const delta=filter===0?0:filter===1?a:filter===2?b:filter===3?Math.floor((a+b)/2):paeth(a,b,c);
      out[p]=(compressed[y*(stride+1)+1+i]+delta)&255;
    }
  }
  return out;
}
// Use pdf-lib's own lexer and raw-stream implementation but reject ambiguous
// duplicate dictionary keys and excessive object nesting rather than relying
// on its last-value-wins recovery. The pinned version exposes this protected
// object parser interface; no global prototype or runtime patching.
class StrictObjectParser extends PDFObjectParser{
  private depth=0;
  parseObject(ref?:PDFRef):PDFObject{
    requireGuard(++this.depth<=64);
    try{return super.parseObject(ref)}finally{this.depth--}
  }
  protected parseDict(ref?:PDFRef):PDFDict{
    this.bytes.assertNext(60);this.bytes.assertNext(60);this.skipWhitespaceAndComments();
    const dict=PDFDict.withContext(this.context),keys=new Set<PDFName>();
    while(!this.bytes.done()&&!(this.bytes.peek()===62&&this.bytes.peekAhead(1)===62)){
      const key=this.parseName();requireGuard(!keys.has(key));keys.add(key);dict.set(key,this.parseObject(ref));this.skipWhitespaceAndComments();
    }
    this.bytes.assertNext(62);this.bytes.assertNext(62);return dict;
  }
  static create(bytes:Uint8Array,context:PDFContext){
    const parser=PDFObjectParser.forBytes(bytes,context);
    const stream=(parser as unknown as {bytes:ConstructorParameters<typeof PDFObjectParser>[0]}).bytes;
    return new StrictObjectParser(stream,context);
  }
  moveTo(n:number){this.bytes.moveTo(n)}
  offset(){return this.bytes.offset()}
}
function streamEntries(o:PDFRawStream,budget:{remaining:number}):Entry[]{
  const d=o.dict,w=array(d,'W'),size=integer(d.get(name('Size'))),index=d.has(name('Index'))?array(d,'Index'):[0,size];
  requireGuard(w.length===3&&w.every(x=>x<=6)&&index.length%2===0&&size<=limit);
  const stride=w.reduce((a,b)=>a+b,0);requireGuard(stride>0);
  let count=0;const seen=new Set<number>();for(let i=0;i<index.length;i+=2){requireGuard(index[i]+index[i+1]<=size);count+=index[i+1]};requireGuard(count<=limit);
  const bytes=xrefRows(o,count,stride,budget);requireGuard(bytes.length===count*stride);
  let p=0;const field=(n:number)=>{let v=0;for(let i=0;i<n;i++)v=v*256+bytes[p++];return v};
  const out:Entry[]=[];
  for(let i=0;i<index.length;i+=2)for(let j=0;j<index[i+1];j++){const id=index[i]+j;requireGuard(!seen.has(id));seen.add(id);const type=w[0]?field(w[0]):1,a=field(w[1]),b=field(w[2]);requireGuard(type<=2);out.push({id,type,a,b})}
  return out;
}
function members(o:PDFRawStream,budget:{remaining:number}):number[]{
  const n=integer(o.dict.get(name('N'))),first=integer(o.dict.get(name('First')));requireGuard(n<=limit);
  const raw=boundedDecode(o,maxIndexDecoded,budget);requireGuard(first<=raw.length);
  const c=new Cursor(raw.subarray(0,first)),ids:number[]=[],offsets:number[]=[],seen=new Set<number>();let previous=-1;
  for(let i=0;i<n;i++){const id=c.number(),offset=c.number();requireGuard(id>0&&!seen.has(id)&&offset>previous&&first+offset<raw.length);seen.add(id);ids.push(id);offsets.push(first+offset);previous=offset}
  c.skip();requireGuard(c.pos===first);
  const parser=StrictObjectParser.create(raw,PDFContext.create()),tail=new Cursor(raw);
  for(let i=0;i<n;i++){
    parser.moveTo(offsets[i]);const value=parser.parseObject();requireGuard(!(value instanceof PDFRawStream));
    tail.pos=parser.offset();tail.skip();requireGuard(tail.pos===(offsets[i+1]??raw.length));
  }
  return ids;
}
// Linearization has a very specific base-file shape, not merely a magic
// dictionary key. A linearized PDF may later be incrementally updated, but
// then its original /L ends at the old base EOF and history is mandatory.
// The currently accepted native form uses the two linked xref tables (as
// emitted by qpdf); unusual/ambiguous forward chains are unavailable.
function linearizedBase(bytes:Uint8Array,dict:PDFDict|undefined,objects:Map<number,ObjectInfo>,
  sections:Map<number,Section>,markers:Marker[]):{first:number;main:number;pure:boolean}|undefined{
  try{
    requireGuard(dict&&integer(dict.get(name('Linearized')))===1&&markers.length>=2);
    const L=integer(dict.get(name('L'))),O=integer(dict.get(name('O'))),E=integer(dict.get(name('E'))),
      N=integer(dict.get(name('N'))),T=integer(dict.get(name('T'))),H=array(dict,'H');
    const first=markers[1].target,baseEnd=markers[1].end;
    requireGuard(markers[0].target===0&&first>0&&L>=baseEnd&&L<=bytes.length&&N>0&&O>0);
    // Only white space may trail the base's second real EOF up to /L.
    for(let i=baseEnd;i<L;i++)requireGuard(ws(bytes[i]));
    const before=[...sections.values()].filter(s=>s.offset<L);
    requireGuard(before.length===2&&before[0].offset===first&&!before[0].stream&&!before[1].stream);
    const primary=before[0],main=before[1],forward=optional(primary.dict,'Prev');
    requireGuard(forward===main.offset&&first<markers[0].start&&markers[0].end<=E&&E<=main.offset&&main.offset<markers[1].start);
    requireGuard(optional(main.dict,'Prev')===undefined&&optional(main.dict,'XRefStm')===undefined&&optional(primary.dict,'XRefStm')===undefined&&main.firstEntryStart!==undefined&&main.firstEntry!==undefined&&T>=main.firstEntryStart&&T<=main.firstEntry);
    // The first-page trailer owns the document root. A contradictory main
    // trailer cannot be exempted as native linearization, even if its /L and
    // offsets are otherwise plausible (pdf-lib can recover a bad Root).
    const root=primary.dict.get(name('Root'));
    requireGuard(root instanceof PDFRef);
    const catalog=[...objects.values()].find(o=>o.id===root.objectNumber&&o.gen===root.generationNumber&&o.kind==='Catalog'&&o.offset>=markers[0].end&&o.end<=E);
    requireGuard(catalog&&primary.entries.some(e=>e.type===1&&e.id===root.objectNumber&&e.a===catalog.offset&&e.b===root.generationNumber));
    for(const k of ['Root','Info','Encrypt','ID']){
      const a=primary.dict.get(name(k)),b=main.dict.get(name(k));
      requireGuard(b===undefined||(a!==undefined&&a.toString()===b.toString()));
    }
    const firstObject=objects.values().next().value as ObjectInfo|undefined;
    requireGuard(firstObject&&firstObject.end<=first&&primary.entries.some(e=>e.type===1&&e.a===firstObject.offset&&e.id===firstObject.id&&e.b===firstObject.gen));
    requireGuard(H.length===2||H.length===4);
    for(let i=0;i<H.length;i+=2){
      const hint=objects.get(H[i]);requireGuard(hint&&hint.streamBytes!==undefined&&H[i]>markers[0].end&&H[i+1]>0&&hint.end<=H[i]+H[i+1]&&H[i]+H[i+1]<=L);
    }
    const firstPage=[...objects.values()].find(o=>o.id===O&&o.kind==='Page'&&o.offset>=markers[0].end&&o.end<=E);
    requireGuard(firstPage);
    // /L may equal original length while the last marker is newer; it is
    // never sufficient alone to suppress history.
    const pure=L===bytes.length&&sections.size===2&&markers.length===2;
    return {first,main:main.offset,pure};
  }catch{return undefined;}
}
export function inspectXrefIntegrity(bytes:Uint8Array):{history:boolean}{
  const context=PDFContext.create(),budget={remaining:maxIndexDecoded};
  const c=new Cursor(bytes),objects=new Map<number,ObjectInfo>(),sections=new Map<number,Section>(),markers:Marker[]=[];
  const refs=new Map<number,number>();let history=false,linearDict:PDFDict|undefined,afterEof=false,unpaired=false;
  // Use the licensed existing PDF object parser for literal and hex strings,
  // dictionaries, and stream boundaries. No search through payload bytes.
  const parser=StrictObjectParser.create(bytes,context);
  const parse=()=>{parser.moveTo(c.pos);const o=parser.parseObject();const end=parser.offset();requireGuard(end>c.pos&&end<=bytes.length);c.pos=end;return o};
  requireGuard(c.at('%PDF-'));while(c.pos<bytes.length&&bytes[c.pos]!==10&&bytes[c.pos]!==13)c.pos++;
  let steps=0;
  while(c.pos<bytes.length){
    c.skip();if(c.pos===bytes.length)break;requireGuard(++steps<=limit);
    if(c.at('%%EOF')){c.take('%%EOF');history=true;afterEof=true;continue;}
    if(c.at('startxref')){
      const start=c.pos;c.take('startxref');const target=c.number();c.spaces();requireGuard(c.at('%%EOF'));c.take('%%EOF');markers.push({target,start,end:c.pos});afterEof=true;continue;
    }
    if(c.at('xref')){
      const offset=c.pos;c.take('xref');const entries:Entry[]=[],seen=new Set<number>();let firstEntry:number|undefined,firstEntryStart:number|undefined;c.skip();
      while(!c.at('trailer')){
        const first=c.number(),n=c.number(),before=c.pos;c.spaces();if(firstEntry===undefined&&n>0){firstEntryStart=before;firstEntry=c.pos}c.skip();requireGuard(n<=limit&&first+n<=limit&&entries.length+n<=limit);
        for(let i=0;i<n;i++){const a=c.number(),b=c.number();c.skip();const type=c.at('n')?1:0;requireGuard(type===1||c.at('f'));c.take(type?'n':'f');const id=first+i;requireGuard(!seen.has(id));seen.add(id);entries.push({id,type,a,b})}
        c.skip();
      }
      c.take('trailer');c.skip();const dict=parse();requireGuard(dict instanceof PDFDict);sections.set(offset,{offset,dict,entries,stream:false,firstEntry,firstEntryStart});continue;
    }
    const offset=c.pos,id=c.number(),gen=c.number();c.skip();c.take('obj');c.skip();const o=parse();
    c.skip();c.take('endobj');
    if(afterEof)unpaired=true;
    if(refs.has(id))history=true;refs.set(id,offset);
    const info:ObjectInfo={id,gen,offset,end:c.pos};
    if(o instanceof PDFDict){const kind=o.get(name('Type'));if(kind instanceof PDFName)info.kind=kind.decodeText();}
    if(o instanceof PDFNumber&&Number.isSafeInteger(o.asNumber())&&o.asNumber()>=0)info.scalar=o.asNumber();
    if(o instanceof PDFDict&&o.has(name('Linearized'))&&objects.size===0)linearDict=o;
    if(o instanceof PDFRawStream){
      const len=o.dict.get(name('Length'));requireGuard(len instanceof PDFNumber||len instanceof PDFRef);
      info.length=len instanceof PDFNumber?integer(len):len;info.streamBytes=o.contents.length;
      const type=o.dict.get(name('Type'));
      // Direct xref/object streams require bounded upfront decode, so later
      // PDFDocument.load cannot inflate arbitrary unchecked index streams.
      if(type===name('XRef'))sections.set(offset,{offset,dict:o.dict,entries:streamEntries(o,budget),stream:true});
      if(type===name('ObjStm')){info.members=members(o,budget);for(const member of info.members){if(refs.has(member))history=true;refs.set(member,offset)}}
    }
    objects.set(offset,info);
  }
  requireGuard(markers.length>0&&sections.size>0);
  const linearized=linearizedBase(bytes,linearDict,objects,sections,markers);
  // Follow actual trailer chain, including the forward Prev in the first-page
  // xref of linearized PDFs. No unrestricted forward/circular chains.
  let current:number|undefined=markers[markers.length-1].target;const visited=new Set<number>(),covered=new Set<number>(),coveredMembers=new Set<string>();
  const byId=new Map<number,ObjectInfo[]>();for(const o of objects.values()){const a=byId.get(o.id)??[];a.push(o);byId.set(o.id,a)}
  for(const o of objects.values())if(o.length!==undefined){
    if(typeof o.length==='number')requireGuard(o.length===o.streamBytes);
    else {
      // A later duplicate length object must not override an older stream's
      // declared length. If physical scalar revisions disagree or cannot be
      // resolved (including compressed lengths), fail closed.
      const ref=o.length,values=byId.get(ref.objectNumber)?.filter(v=>v.gen===ref.generationNumber);
      requireGuard(values?.length&&values.every(v=>v.scalar===o.streamBytes));
    }
  }
  let forward=false;const revisions:Map<number,Entry>[]=[];
  while(current!==undefined){
    requireGuard(!visited.has(current));const section:Section|undefined=sections.get(current);requireGuard(section);
    visited.add(current);
    const check=(s:Section)=>{for(const e of s.entries){
      if(e.type===1){const o=objects.get(e.a);requireGuard(o&&o.id===e.id&&o.gen===e.b);covered.add(e.a)}
    }};
    check(section);
    const revision=new Map(section.entries.map(e=>[e.id,e]));
    const hybrid=optional(section.dict,'XRefStm');
    if(hybrid!==undefined){
      const s=sections.get(hybrid);requireGuard(!section.stream&&s?.stream&&!visited.has(hybrid));visited.add(hybrid);check(s);
      const prev=optional(s.dict,'Prev'),basePrev=optional(section.dict,'Prev');requireGuard(prev===undefined||prev===basePrev);
      const table=revision;
      // Free table entries may intentionally be replaced by compressed entries.
      for(const e of s.entries){const t=table.get(e.id);if(t&&t.type!==0&&e.type!==0)requireGuard(t.type===e.type&&t.a===e.a&&t.b===e.b);revision.set(e.id,e)}
    }
    revisions.push(revision);
    const prev=optional(section.dict,'Prev');
    if(prev!==undefined&&prev>=current){requireGuard(linearized?.first===current&&linearized.main===prev&&!forward);forward=true}current=prev;
  }
  // Resolve compressed xref members in the revision's effective index, never
  // against an arbitrary historical ObjStm with a matching member number.
  const effective=new Map<number,Entry>();let work=0;
  for(const revision of revisions.reverse()){
    for(const [id,e] of revision)effective.set(id,e);
    for(const e of effective.values()){
      requireGuard(++work<=limit*4);
      if(e.type!==2)continue;
      const target=effective.get(e.a);requireGuard(target?.type===1&&target.b===0);
      const container=objects.get(target.a);requireGuard(container?.members?.[e.b]===e.id);
      covered.add(container.offset);coveredMembers.add(container.offset+':'+e.b);
    }
  }
  for(const [i,m] of markers.entries())requireGuard(visited.has(m.target)||(linearized&&i===0&&m.target===0));
  requireGuard(visited.size===sections.size);
  for(const o of objects.values()){
    if(!covered.has(o.offset)&&!sections.has(o.offset))history=true;
    for(let i=0;i<(o.members?.length??0);i++)if(!coveredMembers.has(o.offset+':'+i))history=true;
  }
  if(unpaired&&!linearized?.pure)history=true;
  return {history:history||(!linearized?.pure&&markers.length>1)};
}
