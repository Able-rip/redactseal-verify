import hashlib,json,pathlib,subprocess,time
R=pathlib.Path(__file__).resolve().parent.parent
rows=[]
for f in sorted((R/'test/fixtures').glob('*.pdf')):
 t=time.monotonic();p=subprocess.run(['node',str(R/'bin/redactseal-verify.mjs'),'--json',str(f)],capture_output=True,text=True,timeout=25)
 a=json.loads(p.stdout);assert a['exitCode']==p.returncode and not p.stderr
 rows.append({'fixture':f.name,'sha256':hashlib.sha256(f.read_bytes()).hexdigest(),'exit':p.returncode,'verdict':a['verdict'],'flagged':[c['category'] for c in a['checks'] if c['status']=='flagged'],'elapsedMs':round(1000*(time.monotonic()-t),1)})
out={'scope':'synthetic fixtures / actual Node CLI subprocess / no publication','count':len(rows),'exitCounts':{str(i):sum(x['exit']==i for x in rows) for i in (0,2,3)},'rows':rows}
print(json.dumps(out,indent=2))
