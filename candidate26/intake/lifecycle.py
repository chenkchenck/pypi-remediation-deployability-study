"""Reconcile separate same-host journals. No production inference or authorization."""
from ledger import need,wire
from verify import sha

def watch(w,labels):
    need(set(w)=={'begin','end','before','after','checks','production_eligible'} and
         w['production_eligible'] is False and wire(w['before'])==wire(w['after']),'supervisor continuity')
    ticks=[w['begin']]+[t for k,t in w['checks']]
    need([k for k,t in w['checks']]==labels+['close'] and ticks[-1]==w['end']
         and all(type(x) is int and x>0 for x in ticks)
         and all(a<b for a,b in zip(ticks,ticks[1:])),'watch sequence')
    return dict(w['checks'])

def mounts(d,volume):
    spec={'/tmp':('tmp',True),'/mnt/site':('site',d['stage']!='import_smoke_test'),
          '/mnt/stage2_report':('report',True),'/mnt/cache':('cache',False)}
    if d['stage'] not in ('dependency_resolution','dependency_acquisition'):
        spec['/mnt/offline_cache']=('offline_cache',False)
    ns=d['namespace']
    need(ns['uid']==ns['gid']==65534 and ns['cap']=='0'*16 and ns['no_new_privs']=='1'
         and ns['seccomp']=='2' and ns['mount_ns']==ns['init_ns'],'runtime confinement')
    paths={}
    for line in ns['lines']:
        left,right=line.split(' - ')
        _,_,dev,root,path,flags,*extra=left.split()
        need(path not in paths,'stacked mount')
        paths[path]=(dev,root,set(flags.split(',')),right.split()[0])
    need(paths.keys()==ns['writable'].keys() and all(type(v) is bool for v in ns['writable'].values()),
         'mount coverage')
    devices={'/proc/interrupts','/proc/kcore','/proc/keys','/proc/latency_stats','/proc/timer_list'}
    need(set(ns['character_devices'])==devices and
         all(paths[k][1]=='/null' and paths[k][3]=='tmpfs' for k in devices),'masked devices')
    need({p for p,w in ns['writable'].items() if w}==devices|{p for p,(_,rw) in spec.items() if rw}
         and 'ro' in paths['/'][2],'write surface')
    for phase in ('created','running'):
        table=d[phase]['mounts']
        need(len(table)==len(spec) and {x['Destination'] for x in table}==set(spec),'bind inventory')
        for x in table:
            path=x['Destination']
            name,rw=spec[path]
            mode='rw' if rw else 'ro'
            need(x['Type']=='bind' and x['Propagation']=='rprivate' and x['RW'] is rw
                 and x['Mode']==mode and x['Source']==volume['quarantine']+'/fs/'+name,'bind source')
            dev,sub,opts,fs=paths[path]
            need(dev==volume['loop'] and sub=='/'+name and fs=='ext4' and
                 opts&{'ro','rw'}=={mode} and {'nodev','nosuid'}<=opts and 'noexec' not in opts,'quota device')

def check(files,get,order):
    need(get('losses')==[],'missing callback')
    need(wire(get('windows'))==wire(dict(windows=len(order),terminal='INCONCLUSIVE',
         production_eligible=False)),'window summary')
    supervisor=get('supervisor')['pins']
    outer=get('peer')
    timeline=watch(outer,['load']+[s+':'+k for s in order for k in ('create','release','removed')])
    peer=outer['before']
    need(peer['identity']['exe']=='/usr/bin/containerd' and
         supervisor['/usr/bin/containerd']==peer['identity']['sha'],'supervisor identity')
    anchor=get('anchor')
    need(anchor['id']==get('anchor-removed') and anchor['membership'].endswith('/'+anchor['id']),'anchor')
    prefix=anchor['membership'].rsplit('/',1)[0]
    volume=get('volume')
    seen=set()
    for name in order:
        d=get(name+'.json')
        local=watch(d['peer'],['release'])
        need(d['peer']['before']==peer and timeline[name+':create']<d['peer']['begin']
             <d['start']['begin']<d['start']['end']<timeline[name+':release']<local['release']
             <d['released']<d['checked']<d['peer']['end']<timeline[name+':removed'],'stage window')
        cid=d['id']
        need(d['anchor_before']==d['anchor_release']==anchor and
             d['allocation']==[anchor['group'][0],d['empty_before']['group']]
             and d['membership']==prefix+'/measurement-'+d['execution_id']+'/'+cid,'cgroup membership')
        opening=get(cid+'.start')['opening']
        init=opening['init']
        need(d['start_sha']==sha(files[cid+'.start']) and opening['parent']==d['allocation'][1]
             and (d['pid'],d['birth'])==(init['pid'],init['birth']) and (d['pid'],d['birth']) not in seen,
             'process identity')
        seen.add((d['pid'],d['birth']))
        need(d['stage_seconds']==180 and d['initial_events']==d['baseline']
             and not any(n for fields in d['baseline'].values() for n in fields.values()),'baseline')
        first=get(cid+'/1/entry')
        second=get(cid+'/2/entry')
        origin=second['origin']
        need(first['caller']==d['parent'] and second['caller']==origin['caller']
             and origin['manager']==peer['identity'] and origin['manager_pid']==peer['credentials'][0]
             and second['entered']<=origin['begin']<origin['end']<get(cid+'/2/result')['begin'],
             'callback ancestry')
        mounts(d,volume)
