// Local leak triage, not an export verifier. No source values returned:
// findings are categories only, never text, names or coordinates from the file.
// Beyond catalog structure, this scans page/form content streams for hidden
// or covered text and image XObjects for EXIF/XMP, so the classic
// "black box drawn over selectable text" leak is caught. Heuristics are
// labelled as such in the UI copy; a clean result is not proof of safety.
import {
  decodePDFRawStream, PDFArray, PDFDict, PDFDocument, PDFName, PDFNumber,
  PDFRawStream, PDFStream,
} from '@cantoo/pdf-lib';

import {maxCheckBytes,type CheckFinding,type CheckResult} from './craft-local-check-contract';

import {inspectXrefIntegrity} from './pdf-xref-guard';
const latin1=new TextDecoder('latin1');

type Box={x1:number;y1:number;x2:number;y2:number};
type Mat=[number,number,number,number,number,number];
const identity=():Mat=>[1,0,0,1,0,0];
const apply=(m:Mat,x:number,y:number):[number,number]=>
  [m[0]*x+m[2]*y+m[4],m[1]*x+m[3]*y+m[5]];
// Matrix that applies a first, then b.
const multiply=(a:Mat,b:Mat):Mat=>[
  a[0]*b[0]+a[1]*b[2],a[0]*b[1]+a[1]*b[3],
  a[2]*b[0]+a[3]*b[2],a[2]*b[1]+a[3]*b[3],
  a[4]*b[0]+a[5]*b[2]+b[4],a[4]*b[1]+a[5]*b[3]+b[5],
];
const luminance=(c:[number,number,number])=>0.2126*c[0]+0.7152*c[1]+0.0722*c[2];
const intersect=(a:Box,b:Box):[number,number]=>[
  Math.max(0,Math.min(a.x2,b.x2)-Math.max(a.x1,b.x1)),
  Math.max(0,Math.min(a.y2,b.y2)-Math.max(a.y1,b.y1)),
];

type Tok=
  |{t:'num';v:number}|{t:'name';v:string}|{t:'str';v:string}|{t:'op';v:string}
  |{t:'arr';v:Tok[]}|{t:'dict';v:Map<string,Tok>};

// Minimal content-stream tokenizer: numbers, names, strings, hex strings,
// arrays and inline dicts; everything else is an operator word.
class Scanner{
  pos=0;
  constructor(readonly s:string){}
  next(depth=0):Tok|null{
    if(depth>64)throw new Error('Content-stream nesting limit');
    const s=this.s;
    for(;;){
      while(this.pos<s.length&&' \t\r\n\f\0'.includes(s[this.pos]))this.pos++;
      if(s[this.pos]==='%'){while(this.pos<s.length&&s[this.pos]!=='\n')this.pos++;continue;}
      break;
    }
    if(this.pos>=s.length)return null;
    const ch=s[this.pos];
    if(ch==='(')return{t:'str',v:this.string()};
    if(ch==='<'){
      if(s[this.pos+1]==='<'){this.pos+=2;return{t:'dict',v:this.dict(depth+1)};}
      return{t:'str',v:this.hexString()};
    }
    if(ch==='['){this.pos++;const v:Tok[]=[];
      for(;;){const tok=this.next(depth+1);if(!tok)throw new Error('Unclosed content-stream array');if(tok.t==='op'&&tok.v===']')break;v.push(tok);}
      return{t:'arr',v};}
    if(ch===']'||ch==='>'||ch==='{'||ch==='}'){this.pos++;return{t:'op',v:ch};}
    if(ch==='/'){this.pos++;const start=this.pos;
      while(this.pos<s.length&&!' \t\r\n\f\0()<>[]{}/%'.includes(s[this.pos]))this.pos++;
      return{t:'name',v:s.slice(start,this.pos)};}
    const start=this.pos;
    while(this.pos<s.length&&!' \t\r\n\f\0()<>[]{}/%'.includes(s[this.pos]))this.pos++;
    // Malformed delimiters must never keep the scanner in a no-progress loop.
    // The outer inspection reports unavailable rather than falsely clean.
    if(this.pos===start)throw new Error('Invalid content-stream token');
    const word=s.slice(start,this.pos);
    const num=Number(word);
    return word!==''&&Number.isFinite(num)&&/^[+-]?(\d|\.)/.test(word)
      ?{t:'num',v:num}:{t:'op',v:word};
  }
  private string():string{
    const s=this.s;let depth=0,out='';
    while(this.pos<s.length){
      const ch=s[this.pos++];
      if(ch==='\\'){
        const esc=s[this.pos++];
        if(esc==='n')out+='\n';else if(esc==='r')out+='\r';
        else if(esc==='t')out+='\t';else if(esc==='b')out+='\b';
        else if(esc==='f')out+='\f';else if(esc==='('||esc===')'||esc==='\\')out+=esc;
        else if(esc>='0'&&esc<='7'){
          let oct=esc;
          for(let i=0;i<2&&s[this.pos]>='0'&&s[this.pos]<='7';i++)oct+=s[this.pos++];
          out+=String.fromCharCode(parseInt(oct,8));
        }else if(esc!=='\n'&&esc!=='\r'&&esc!==undefined)out+=esc;
        continue;
      }
      if(ch==='('){depth++;if(depth>1)out+=ch;continue;}
      if(ch===')'){depth--;if(depth===0)break;out+=ch;continue;}
      out+=ch;
    }
    if(depth!==0)throw new Error('Unclosed content-stream string');
    return out;
  }
  private hexString():string{
    const s=this.s;this.pos++;let hex='';
    while(this.pos<s.length&&s[this.pos]!=='>'){
      if(/[0-9a-fA-F]/.test(s[this.pos]))hex+=s[this.pos];
      this.pos++;
    }
    if(this.pos>=s.length)throw new Error('Unclosed content-stream hex string');
    this.pos++;
    if(hex.length%2)hex+='0';
    let out='';
    for(let i=0;i<hex.length;i+=2)out+=String.fromCharCode(parseInt(hex.slice(i,i+2),16));
    return out;
  }
  private dict(depth:number):Map<string,Tok>{
    const map=new Map<string,Tok>();
    for(;;){
      const key=this.next(depth);
      if(!key)throw new Error('Unclosed content-stream dictionary');
      if(key.t==='op'&&key.v==='>'){ // consume second '>' of '>>'
        if(this.s[this.pos]!=='>' )throw new Error('Invalid content-stream dictionary');
        this.pos++;
        break;
      }
      if(key.t!=='name')continue;
      const value=this.next(depth);
      if(!value)throw new Error('Missing content-stream dictionary value');
      map.set(key.v,value);
    }
    return map;
  }
  // After the ID operator of an inline image: one whitespace byte, raw data,
  // then whitespace + EI + delimiter. Skip the data so it is not tokenized.
  skipInlineImage(){
    const rest=this.s.slice(this.pos);
    const match=/\sEI(?=[\s<>\[\]{}/%()]|$)/.exec(rest);
    this.pos=match?this.pos+match.index+3:this.s.length;
  }
}

// Scan one content stream. pageBox is null for form XObjects, whose local
// coordinates say nothing about the page, so off-page is skipped there.
function scanContent(
  content:string,pageBox:Box|null,alphaByName:Map<string,number>,
  found:Set<CheckFinding>,
){
  const scanner=new Scanner(content);
  let ctm=identity(),fill:[number,number,number]=[0,0,0],alpha=1;
  let fontSize=0,renderMode=0,leading=0;
  let textMat=identity(),lineMat=identity();
  const stack:{ctm:Mat;fill:[number,number,number];alpha:number;
    fontSize:number;renderMode:number}[]=[];
  const runs:{box:Box;seq:number}[]=[];
  const fills:{box:Box;seq:number;lum:number}[]=[];
  let path:Box|null=null,seq=0;
  const pathPoint=(x:number,y:number)=>{
    const [px,py]=apply(ctm,x,y);
    path=path
      ?{x1:Math.min(path.x1,px),y1:Math.min(path.y1,py),
        x2:Math.max(path.x2,px),y2:Math.max(path.y2,py)}
      :{x1:px,y1:py,x2:px,y2:py};
  };
  const showText=(text:string)=>{
    if(!text.trim())return;
    seq++;
    const effSize=fontSize*(Math.hypot(textMat[2],textMat[3])||1)
      *(Math.hypot(ctm[2],ctm[3])||1);
    const [ox,oy]=apply(ctm,textMat[4],textMat[5]);
    const box:Box={x1:ox,y1:oy,x2:ox+Math.max(1,text.length*effSize*0.5),
      y2:oy+Math.max(effSize,1)};
    let hidden=renderMode===3||renderMode===7||alpha<=0.01||effSize<4;
    if(!hidden&&luminance(fill)>=0.98){
      // White text is only hidden when no dark shape was painted under it.
      const area=Math.max(1,(box.x2-box.x1)*(box.y2-box.y1));
      const onDark=fills.some(f=>{
        if(f.lum>=0.5)return false;
        const [w,h]=intersect(box,f.box);
        return w*h>=0.5*area;
      });
      if(!onDark)hidden=true;
    }
    if(!hidden&&pageBox&&(box.x2<pageBox.x1||box.x1>pageBox.x2||
      box.y2<pageBox.y1||box.y1>pageBox.y2))hidden=true;
    if(hidden)found.add('hiddenText');
    if(renderMode!==3&&renderMode!==7&&effSize>=4)runs.push({box,seq});
    textMat=[...textMat] as Mat;
    textMat[4]+=text.length*fontSize*0.5;
  };
  let operands:Tok[]=[];
  for(;;){
    const tok=scanner.next();
    if(!tok)break;
    if(tok.t!=='op'){operands.push(tok);continue;}
    const op=tok.v,args=operands;operands=[];
    const nums=args.filter((a):a is Extract<Tok,{t:'num'}>=>a.t==='num').map(a=>a.v);
    const lastStr=[...args].reverse().find(a=>a.t==='str');
    if(op==='BI'){ // inline image: dict entries, ID, raw data, EI
      for(;;){const t=scanner.next();if(!t||(t.t==='op'&&t.v==='ID'))break;}
      scanner.skipInlineImage();
    }
    else if(op==='q')stack.push({ctm,fill,alpha,fontSize,renderMode});
    else if(op==='Q'){const s=stack.pop();
      if(s){ctm=s.ctm;fill=s.fill;alpha=s.alpha;fontSize=s.fontSize;renderMode=s.renderMode;}}
    else if(op==='cm'&&nums.length>=6)ctm=multiply(nums.slice(0,6) as Mat,ctm);
    else if(op==='rg'&&nums.length>=3)fill=[nums[0],nums[1],nums[2]];
    else if(op==='g'&&nums.length>=1)fill=[nums[0],nums[0],nums[0]];
    else if(op==='k'&&nums.length>=4)
      fill=[(1-nums[0])*(1-nums[3]),(1-nums[1])*(1-nums[3]),(1-nums[2])*(1-nums[3])];
    else if((op==='sc'||op==='scn')&&nums.length>=1){
      if(nums.length===1)fill=[nums[0],nums[0],nums[0]];
      else if(nums.length===3)fill=[nums[0],nums[1],nums[2]];
      else if(nums.length>=4)
        fill=[(1-nums[0])*(1-nums[3]),(1-nums[1])*(1-nums[3]),(1-nums[2])*(1-nums[3])];
    }
    else if(op==='gs'){const name=args.find(a=>a.t==='name');
      alpha=name?alphaByName.get(name.v)??1:1;}
    else if(op==='BT'){textMat=identity();lineMat=identity();}
    else if(op==='Tf'&&nums.length>=1)fontSize=nums[nums.length-1];
    else if(op==='Tr'&&nums.length>=1)renderMode=nums[0];
    else if(op==='TL'&&nums.length>=1)leading=nums[0];
    else if(op==='Tm'&&nums.length>=6){textMat=nums.slice(0,6) as Mat;lineMat=textMat;}
    else if(op==='Td'||op==='TD'){
      if(nums.length>=2){lineMat=[...lineMat] as Mat;
        lineMat[4]+=nums[0];lineMat[5]+=nums[1];textMat=lineMat;
        if(op==='TD')leading=-nums[1];}}
    else if(op==='T*'){lineMat=[...lineMat] as Mat;
      lineMat[5]-=leading||fontSize;textMat=lineMat;}
    else if(op==='Tj'||op==="'"||op==='"'){if(lastStr?.t==='str')showText(lastStr.v);}
    else if(op==='TJ'){const arr=args.find(a=>a.t==='arr');
      if(arr?.t==='arr')showText(arr.v.filter(a=>a.t==='str')
        .map(a=>(a as Extract<Tok,{t:'str'}>).v).join(''));}
    else if(op==='BDC'){const dict=args.find(a=>a.t==='dict');
      const actual=dict?.t==='dict'?dict.v.get('ActualText'):undefined;
      if(actual?.t==='str'&&actual.v.trim())found.add('hiddenText');}
    else if((op==='m'||op==='l')&&nums.length>=2)pathPoint(nums[0],nums[1]);
    else if(op==='c'&&nums.length>=6){pathPoint(nums[0],nums[1]);
      pathPoint(nums[2],nums[3]);pathPoint(nums[4],nums[5]);}
    else if(op==='v'||op==='y'){for(let i=0;i+1<nums.length;i+=2)pathPoint(nums[i],nums[i+1]);}
    else if(op==='re'&&nums.length>=4){pathPoint(nums[0],nums[1]);
      pathPoint(nums[0]+nums[2],nums[1]+nums[3]);}
    else if(op==='f'||op==='f*'||op==='B'||op==='B*'||op==='b'||op==='b*'){
      // Only an opaque fill can cover text; translucent highlights cannot.
      if(path&&alpha>0.9){seq++;fills.push({box:path,seq,lum:luminance(fill)});}
      path=null;
    }
    else if(op==='S'||op==='s'||op==='n')path=null;
    // W/W* keep the path: the following painting operator consumes it.
  }
  for(const run of runs){
    const runW=run.box.x2-run.box.x1,runH=run.box.y2-run.box.y1;
    const covered=fills.some(f=>{
      if(f.seq<=run.seq)return false;
      const [w,h]=intersect(run.box,f.box);
      return h>=0.6*runH&&w>=0.3*runW;
    });
    if(covered){found.add('coveredText');break;}
  }
}

function streamText(stream:PDFStream):string{
  if(stream instanceof PDFRawStream)
    return latin1.decode(decodePDFRawStream(stream).decode());
  const raw=stream as PDFStream&{getContentsString?:()=>string};
  return raw.getContentsString?.()??'';
}

function alphaByName(resources:PDFDict|undefined):Map<string,number>{
  const map=new Map<string,number>();
  const states=resources?.lookup(PDFName.of('ExtGState'));
  if(states instanceof PDFDict){
    for(const [name,value] of states.entries()){
      const dict=states.context.lookup(value);
      if(dict instanceof PDFDict){
        const ca=dict.lookup(PDFName.of('ca'));
        if(ca instanceof PDFNumber)map.set(name.decodeText(),ca.asNumber());
      }
    }
  }
  return map;
}

function resourcesOf(dict:PDFDict):PDFDict|undefined{
  const resources=dict.lookup(PDFName.of('Resources'));
  return resources instanceof PDFDict?resources:undefined;
}

// EXIF and XMP live in JPEG APP1 segments near the start of the image data;
// an image-level /Metadata stream is the PDF-native equivalent. Values are
// never read out, only presence is reported.
function imageCarriesDetails(stream:PDFStream):boolean{
  if(stream.dict.has(PDFName.of('Metadata')))return true;
  if(!(stream instanceof PDFRawStream))return false;
  const head=latin1.decode(stream.contents.subarray(0,262144));
  if(head.includes('Exif\0\0')||head.includes('ns.adobe.com/xap/1.0'))return true;
  if(stream.contents.length>2*1024*1024)return false;
  try{ // image data may sit under a Flate/ASCII filter; DCT/JPX throw here
    const decoded=latin1.decode(decodePDFRawStream(stream).decode()
      .subarray(0,262144));
    return decoded.includes('Exif\0\0')||decoded.includes('ns.adobe.com/xap/1.0');
  }catch{return false;}
}

export async function inspectLocalPdf(file:Blob):Promise<CheckResult>{
  if(file.size<16 || file.size>maxCheckBytes)return {status:'unavailable'};
  let bytes:Uint8Array|undefined;
  try{
    bytes=new Uint8Array(await file.arrayBuffer());
    if(String.fromCharCode(...bytes.subarray(0,5))!=='%PDF-')return {status:'unavailable'};
    const integrity=inspectXrefIntegrity(bytes);
    const pdf=await PDFDocument.load(bytes,{ignoreEncryption:false,updateMetadata:false,throwOnInvalidObject:true});
    const pages=pdf.getPages();
    if(pdf.isEncrypted || pages.length<1 || pages.length>100)return {status:'unavailable'};
    const has=(d:PDFDict,...keys:string[])=>keys.some(k=>d.has(PDFName.of(k)));
    const found=new Set<CheckFinding>();
    for(const page of pages){
      const contents=page.node.Contents();
      const streams:PDFStream[]=[];
      if(contents instanceof PDFStream)streams.push(contents);
      else if(contents instanceof PDFArray)
        for(let i=0;i<contents.size();i++){
          const stream=contents.lookupMaybe(i,PDFStream);
          if(stream)streams.push(stream);
        }
      if(!streams.length)continue;
      // A content stream we cannot decode must not read as "clean":
      // streamText throws and the outer catch reports unavailable.
      const content=streams.map(streamText).join('\n');
      const crop=page.getCropBox();
      const inherited=page.node.getInheritableAttribute(PDFName.of('Resources'));
      const resources=resourcesOf(page.node)
        ??(pdf.context.lookup(inherited) instanceof PDFDict
          ?pdf.context.lookup(inherited) as PDFDict:undefined);
      scanContent(content,
        {x1:crop.x,y1:crop.y,x2:crop.x+crop.width,y2:crop.y+crop.height},
        alphaByName(resources),found);
    }
    for(const [,object] of pdf.context.enumerateIndirectObjects()){
      if(!(object instanceof PDFStream))continue;
      const subtype=object.dict.lookup(PDFName.of('Subtype'));
      const kind=subtype instanceof PDFName?subtype.decodeText():'';
      if(kind==='Image'&&imageCarriesDetails(object))found.add('imageDetails');
      else if(kind==='Form'){
        // Form XObjects and annotation appearances can carry their own
        // hidden or covered text; orphaned ones are still in the file.
        // An undecodable or malformed form may still carry hidden data.
        // Do not report a clean inspection just because the page stream ran.
        scanContent(streamText(object),null,
          alphaByName(resourcesOf(object.dict)),found);
      }
    }
    const findings:CheckFinding[]=
      (['hiddenText','coveredText','imageDetails'] as CheckFinding[])
        .filter(f=>found.has(f));
    const info=pdf.context.lookup(pdf.context.trailerInfo.Info);
    if((info instanceof PDFDict&&info.keys().length>0) || has(pdf.catalog,'Metadata') ||
       pages.some(p=>has(p.node,'Metadata','PieceInfo')))findings.push('details');
    if(has(pdf.catalog,'AcroForm') || pages.some(p=>{
      const a=p.node.Annots();
      return a instanceof PDFArray&&a.size()>0;
    }))findings.push('notes');
    if(has(pdf.catalog,'Outlines','Names','AF'))findings.push('navigation');
    if(has(pdf.catalog,'OCProperties'))findings.push('layers');
    if(integrity.history)findings.push('history');
    return {status:'ok',findings};
  }catch{return {status:'unavailable'};}
  finally{bytes?.fill(0);}
}
