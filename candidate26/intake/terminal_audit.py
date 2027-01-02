"""Offline synthetic only. Never import, extract, or execute the inspected inputs."""
import json,re
from pathlib import Path
from ledger import need,wire
from evidence import decode,PINS
from verify import sha
from stage_chain import PLAN
from closure import close
ORDER=PLAN+('exit137','pids','oom')

def review(files,version,commit,run,image,config,*,cold=False):
    order=PLAN[:6]+("offline_byte_probe",)+PLAN[6:] if cold else ORDER
    files_read=files.__getitem__
    def load(name):return decode(files_read(name))
    validate_projection(files,version,commit,run,image,config,cold=cold)
    if cold:
        from lifecycle import check
        check(files,load,order)
        need(load('identity')==dict(commit=commit,run_id=str(run),attempt='1',job='trial',
             python_version=version,image=image,production_eligible=False),'cold run identity')
    else:need(files_read('identity').decode().split()==[commit,str(run),'1','trial'],'run identity')
    need(files_read('cleanup')==b'cleaned\n' and load('manager-shutdown')=={'status':0,'clean':True}
         and load('shutdown.json')=={'status':0,'scope_exists':False},'shutdown')
    volume=load('volume')
    need(volume['cleanup'] is volume['detached'] is True,'volume')
    if cold:
        need(volume['private_network']['removed'] is True and len(volume['owned_peers'])==2
             and all(p['status']=='removed' for p in volume['owned_peers']) and
             'pending_peer' not in volume,'cold teardown')
    else:need(volume['proxy_removed'] is True,'proxy')
    m=load('measurement.json')
    need(m['scope']=='synthetic' and m['decision']=='HOLD' and m['production_eligible'] is False,'scope')
    times=None
    if 'before-unmount' in files:
        times=[load(k) for k in ('before-unmount','after-unmount','after-daemon')]
        need(times[0]<times[1]<times[2],'clock')
    times.extend(load(k) for k in ('before-layer-release','after-layer-release'))
    need(times[2]<times[3]<times[4],'layers')
    a,b=load('layer-mounted'),load('layer-detached')
    need(a['size']==2147483648 and a['key']==b['key']!=volume['loop'] and b['detached'] is True,'device')
    need(a['begin']<times[0] and times[2]<b['before']<b['after']<times[3],'device order')
    for row in (a,b):
        front,back=row['mount'].split(' - ')
        fields=front.split()
        need(fields[2:5]==[a['key'],'/',str(Path(volume['quarantine']).parent/'data')]
             and back.startswith('ext4 ') and {'nodev','nosuid','rw'}<=set(fields[5].split(',')),'mount')
    detach=b
    executable=None
    serials=set()
    admission=volume['admission']
    need(admission['available'][0]>=8*1024**3 and admission['available'][1]>=262144,'capacity')
    total=None
    prior=None
    executions=set()
    inodes=set()

    report=load('late_review.json')
    need(report['matched']==len(order) and report['production_eligible'] is False and report['terminal']=='INCONCLUSIVE','review')
    observations=[]
    for s,r in zip(order,m['stages'],strict=True):
        doc=load(s+'.json')
        late=load('late-'+s+'.json')
        need(sha(files_read(s+'.json'))==r['source_sha256'] and
             doc['id']==late['container'] and late['group']==doc['start']['group']
             and doc['execution_id']==r['execution_id']==late['execution']
             and doc['stage']==late['stage']==r['stage']==s and late['scope']=='synthetic-only'
             and doc['commit']==late['commit']==commit and doc['attempt']==late['attempt']=='1'
             and doc['run_id']==late['run']==str(run),'stage identity')
        need(doc['python_version']==version and late['production_eligible'] is False,'version')
        need(doc['execution_id'] not in executions and tuple(late['group']) not in inodes,'reused identity')
        inodes.add(tuple(late['group']))
        executions.add(doc['execution_id'])
        need(doc['user']=='65534:65534' and doc['host']['ReadonlyRootfs'] is True and not doc['host']['Privileged']
             and doc['host']['CapDrop']==['ALL'] and doc['host']['SecurityOpt']==['no-new-privileges'],'sandbox')
        start=doc['outer_before']
        if prior is not None:
            need(prior['parent']==start['parent'] and prior['at']<start['at'],'outer continuity')
        else:
            total={k:dict.fromkeys(v,0) for k,v in start['counts'].items()}
        need(total==start['counts'],'prior events')
        for k,fields in total.items():
            for key in fields:fields[key]+=doc['event_span'][k][key]
        prior=doc['closed']
        need(total==prior['counts']==doc['outer_after'] and prior['parent']==start['parent'],'outer sum')
        build=(late['reader_sha256'],late['abi'])
        if executable is None:executable=build
        need(build==executable,'abi drift')

        x=r['resource']
        for k,v in x['source_sha256'].items():need(sha(files_read(k))==v,'file')
        bind,final=late['reader'].splitlines()
        a,b,c=late['reader_raw'].splitlines()
        label,*w=b.split()
        start,closing,detached=map(int,w)
        need(label=='WINDOW' and (a,c)==(bind,final) and start<=late['bound_ns']<closing<=detached<=late['joined_ns'],'window')
        tag,*nums=final.split()
        v=list(map(int,nums))
        need(bind==late['binding']==f'BOUND {v[0]}' and v[0]>0 and v[0] not in serials
             and tag=='FINAL' and len(v)==25 and late['reader_exit']==0,'binding')
        serials.add(v[0])
        need(0<=v[15]<=v[12]<2**64,'offline usage')
        need(all(0<=n<2**64 for n in v),'unsigned kernel counts')
        need(v[19]==doc['start']['group'][1] and v[19]>0,'kernel leaf')
        need(x['delete_begin_ns']<=v[18]<=closing and v[16]<=v[17]<=closing,'release clock')
        need(late['cell_released_ns']==load('cell-released')<=late['signal_ns']<closing,'release control')
        names=['low','high','max','oom','oom_kill','oom_group_kill','sock_throttled']
        events=dict(zip(names,v[20:23]+v[8:10]+v[23:],strict=True))
        need(events==x['events']['memory.events'],'released counts')
        need(all(late['abi']['enums']['MEMCG_'+k.upper()]==i for i,k in zip([0,1,2,3,4,5,9],names,strict=True)),'BTF slots')
        for trace in (doc['empty_after'],load(doc['id']+'/1/entry')['snapshot']):
            samples=[dict((k,int(n)) for k,n in (line.split() for line in raw.splitlines()))
                     for key,_,raw,_ in trace['entries'] if key=='memory.events']
            need(samples==[events,events],'counter projection')
        tail=load(doc['id']+'/1/result')['tail']
        parent=doc['empty_after']
        for snap,expected_peak in [(tail,x['leaf_tail_peak_bytes']),(parent,x['retained_parent_peak_bytes'])]:
            need(snap['entries'][4][0]=='memory.peak' and int(snap['entries'][4][2])==expected_peak,'raw peak')
        def cpu(trace):
            name,_,text,_=trace['entries'][5]
            need(name=='cpu.stat','CPU identity')
            vals=dict(row.split() for row in text.splitlines())
            return [int(vals[key]) for key in ('usage_usec','system_usec','user_usec')]
        need(cpu(tail)==cpu(parent),'CPU at release')
        need(r['production_eligible'] is False and r['installation_endpoint'] is None and r['import_endpoint'] is None,'endpoint')
        need(doc['start']['end']<=late['bound_ns']<doc['released']<x['delete_begin_ns']
             <=v[16]<=detached,'clock')
        oom=s=='oom'
        pid=int(s=='pids')
        code=137 if s in ('oom','exit137') else 0
        need(v[1:6]==[1,1,pid,pid,pid] and v[10:12]==[0,1] and v[13:15]==v[8:10]
             and x['events']['pids.events']=={'max':pid}
             and doc['state']['OOMKilled'] is oom and doc['attached']==doc['state']['ExitCode']==code
             and x['window']['cpu_consistent'] is True,'events')
        need(events['oom_kill']==int(oom) and events['oom_group_kill']<=int(oom)
             and not any(events[k] for k in ('low','high','sock_throttled'))
             and all((events[k]>0)==oom for k in ('max','oom')),'pressure events')
        flags={'pids':['kernel_pid_limit'],'exit137':['termination_without_oom_proof'],
               'oom':['runtime_confirmed_oom','kernel_oom_event','memory_limit_pressure']}
        need(r['measurement_validity']=='review' and r['flags']==flags.get(s,[])+['terminal_unresolved'],'classification')
        if s in flags:
            need(doc['host']['NetworkMode']=='none' and doc['limits']=={'cpu.max':'200000 100000',
                 'memory.max':'4294967296','memory.swap.max':'0','pids.max':'128'},'limits')
            need(doc['stdout']==('limit 127\n' if pid else '') and doc['stderr']=='','logs')
            if oom:need(doc['host_available_kib']>=7*1024**2,'host reserve')
        need(late['page']==4096 and x['leaf_tail_peak_bytes']<=v[12]*4096<=x['retained_parent_peak_bytes'],'peak')
        observations.append(dict(closure=close(load,doc,x,late),stage=s,execution=doc['execution_id'],serial=v[0],group=v[19],
                                 pid_free_ns=v[18],memory_free_ns=v[17],peak_bytes=v[7]*4096,
                                 pid_max=v[3],memory_events=events,flags=r['flags'],
                                 source_sha256=r['source_sha256'],terminal='INCONCLUSIVE'))
        need(v[6]==1 and v[16]<=v[17]<=closing and v[12]<=v[7] and v[8:10]==v[13:15]
             and v[7]*4096<=x['retained_parent_peak_bytes'],'final')
    need(total==load('scope-close')['counts']==m['lifecycle']['counts'],'final counters')
    if cold:need(not any(n for fields in total.values() for n in fields.values()),'nonzero cold counters')
    else:need(total['pids.events']['max']==1 and total['memory.events']['oom_kill']==1,'nonzero controls')
    return observations

def validate_projection(files,version,commit,run,image,config,*,cold=False):
    order=PLAN[:6]+("offline_byte_probe",)+PLAN[6:] if cold else ORDER
    def get(name):return decode(files[name])
    v,m,report=map(get,['volume','measurement.json','late_review.json'])
    cell=v['execution_id']
    ident=dict(python_version=version,commit=commit,image=image,run_id=str(run),attempt='1')
    need(re.fullmatch('[0-9a-f]{32}',cell) and m['cell']==cell and m['identity']==ident,'measurement identity')
    need(m['resource_sha256']==v['fingerprint']==PINS['resources'] and
         wire(v['admission']['config'])==wire(config),'resource identity')
    need(v['synthetic'] is True and v['production_eligible'] is False and
         v['key']==['synthetic-private',image,'linux/amd64'],'volume identity')
    need(report['scope']=='synthetic-only' and report['pin_source']=='synthetic-same-host'
         and set(report['pins'])==set(order),'receipt inventory')
    need(len(m['stages'])==len(v['records'])==len(order),'stage count')
    seen=set()
    for name,stage,rec in zip(order,m['stages'],v['records'],strict=True):
        d=get(name+'.json')
        late=get('late-'+name+'.json')
        rid=d['execution_id']
        cid=d['id']
        need(re.fullmatch('[0-9a-f]{64}',cid) and cid not in seen and re.fullmatch('[0-9a-f]{32}',rid)
             and d['joined_cell']==cell and d['target_id']=='synthetic-'+cell
             and all(d[k]==val for k,val in ident.items()) and d['resource_sha256']==PINS['resources']
             and d['synthetic'] is True and d['production'] is False,'stage binding')
        seen.add(cid)
        need(wire(rec)==wire(dict(stage=name,execution_id=rid,container=cid,removed=True))
             and d['removed'] is d['group_removed'] is True,'container cleanup')
        x=stage['resource']
        for item in [x,d['retained'],d['journal'],d['verdict']]:
            need(item['terminal']=='INCONCLUSIVE' and item['production_eligible'] is False,'terminal promotion')
        need(x['window']['terminal']=='INCONCLUSIVE' and d['verdict']['consistent'] is True,'window scope')
        need(not any(key in d for key in ('timeout','forced_signal','interrupted','monitor_error','measurement_tool_error','audit_integrity_error')),'abnormal stage')
        need(d['state']['Status']=='exited' and d['state']['Pid']==0 and d['state']['Running'] is False
             and not d['state']['Error'] and type(d['attached']) is type(d['state']['ExitCode']) is int,'runtime state')
        need(d['limits']=={'cpu.max':'200000 100000','memory.max':'4294967296','memory.swap.max':'0','pids.max':'128'}
             and d['host']['NetworkMode']==(v['private_network' if cold else 'bridge']['name'] if name in PLAN[4:6] else 'none'),'stage limits')
        expected={cid+'.start',cid+'.scope','host-pins'}
        journal=d['journal']['callback_sha256']
        need(set(journal)=={'1','2'} and d['journal']['callbacks']==2,'callback coverage')
        for slot in ('1','2'):
            keys=[f'{cid}/{slot}/{suffix}' for suffix in ('entry','result')]
            expected.update(keys)
            need(journal[slot]==[sha(files[k]) for k in keys] and get(keys[0])['id']==cid,'callback identity')
        need(set(x['source_sha256'])==expected and files[cid+'.scope']==rid.encode(),'source inventory')
        start=get(cid+'.start')
        tail=get(cid+'/1/result')
        need(start['args'][-2:]==['start',cid] and start['opening']['snapshot']['group']==d['start']['group']
             and tail['begin']==x['delete_begin_ns'] and tail['tail']['group']==d['start']['group']
             and tail['tail']['end']<tail['begin']<tail['end']<=tail['checked']<d['empty_after']['begin'],'leaf chronology')
        counters=x['events']
        need(all(type(n) is int and 0<=n<2**64 for c in counters.values() for n in c.values())
             and wire(d['event_span'])==wire(counters)==wire(d['end']),'event encoding')
        for trace,empty in [(start['opening']['snapshot'],True),(d['start'],True),
                            (get(cid+'/1/entry')['snapshot'],False),(tail['tail'],False),(d['empty_after'],False)]:
            for key,fields in counters.items():
                texts=[r[2] for r in trace['entries'] if r[0]==key]
                need(len(texts)==2 and texts[0]==texts[1],'counter drift')
                rows=[line.split() for line in texts[0].splitlines()]
                need(len(rows)==len(fields) and all(len(row)==2 for row in rows)
                     and dict(rows)=={k:'0' if empty else str(n) for k,n in fields.items()},'counter evidence')
        window=late['link_window']
        times=[window[k] for k in ('armed_ns','closing_ns','detached_ns')]
        need(all(type(t) is int and t>0 for t in times) and
             late['reader_raw'].splitlines()[1]=='WINDOW '+' '.join(map(str,times)),'reader clock')
        ctx={k:d[k] for k in ('commit','run_id','attempt','resource_sha256','python_version','image',
                               'joined_cell','target_id','execution_id','stage','id')}
        ctx.update(group=d['start']['group'],stage_sha256=sha(files[name+'.json']))
        doc=dict(context=ctx,scope='synthetic-only',armed_ns=late['bound_ns'],joined_ns=times[1],
                 reader_exit=late['reader_exit'],reader=late['reader'],page=late['page'])
        need(sha(json.dumps(doc,sort_keys=True).encode())==report['pins'][name],'receipt digest')
