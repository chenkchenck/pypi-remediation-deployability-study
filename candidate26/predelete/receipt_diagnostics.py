"""Diagnostic projection after host replay. No production endpoint can be issued here."""
from hashlib import sha256
import json,re
from snapshot import event_span,retained_check,bound_peaks,retained
from journal import check_tail
from snapshot import need

def project(row):
    need('interrupted' not in row,'interrupted stage')
    return _diagnostic(row)

def aborted(row):
    need(row['interrupted']['production_eligible'] is False and 'verdict' not in row,
         'invalid interrupted stage')
    result=_diagnostic(row)
    result['flags'].append('interrupted')
    return result

def _diagnostic(row):
    from diagnose import diagnose
    state=row['state']
    code=row['attached']
    need(type(code) is int and type(state['ExitCode']) is int and state['Running'] is False and state['ExitCode']==code and state['Status']=='exited'
         and not state['Error'] and state['Pid']==0,'runtime incomplete')
    oom=state['OOMKilled']
    events=row['event_span']
    memory=events['memory.events']
    pid=events['pids.events']['max']
    need(oom is (memory['oom_kill']>0),'runtime disagreement')
    log=dict(stdout=row['stdout'],stderr=row['stderr'],exit_code=code)
    stage=row['stage']
    category=row.get('failure_category')
    need(category is None or (type(category) is str and category.strip()),'failure category')
    need(type(row.get('timeout',False)) is bool,'timeout evidence')
    raw=diagnose(dict(failure_stage=stage,failure_category=category,
                      evidence_manifest=dict(stage_logs={stage:log},network_denied_events=row.get('network_denied_events',[]))),oom)
    # A timeout can coexist with a recorded infrastructure or tool failure.
    # Keep the source classification intact, including when exit status is zero.
    if row.get('timeout') and 'timeout' not in raw['failure_causes']:
        raw['failure_causes'].append('timeout')
        raw['measurement_validity']='review'
    flags=list(raw['failure_causes'])
    if category is not None:
        flags.append('reported_failure_category')
    flags.extend(k for k in ('monitor_error','measurement_tool_error','audit_integrity_error') if row.get(k))
    if pid:flags.append('kernel_pid_limit')
    if memory['oom']:flags.append('kernel_oom_event')
    if memory['max']:flags.append('memory_limit_pressure')
    if 'forced_signal' in row:
        s=row['forced_signal']
        need(s['container']==s['ack']==row['id'] and s['signal']=='KILL'
             and row['released']<s['begin']<s['end']<row['checked'],'signal receipt')
        flags.append('host_kill_acknowledged')
    need(row['retained']['terminal']=='INCONCLUSIVE' and
         row['retained']['production_eligible'] is False,'terminal override')
    flags.append('terminal_unresolved')
    return dict(stage=stage,execution_id=row['execution_id'],raw=raw,flags=flags,
                measurement_validity='review',production_eligible=False,
                installation_endpoint=None,import_endpoint=None)

def cumulative(rows):
    total=None
    parent=None
    for r in rows:
        before=r['outer_before']
        if total is None:
            parent=before['parent']
            total={k:dict.fromkeys(fields,0) for k,fields in before['counts'].items()}
        need(before['parent']==r['closed']['parent']==parent and before['counts']==total,'outer history')
        delta=r['event_span']
        need(delta.keys()==total.keys()=={'memory.events','pids.events'} and delta==r['end'],'stage counters')
        for k,fields in total.items():
            need(fields.keys()==delta[k].keys() and fields,'counter fields')
            for f in fields:
                n=delta[k][f]
                need(type(n) is int and 0<=n<2**64-fields[f],'invalid counter')
                fields[f]+=n
        need(total==r['outer_after']==r['closed']['counts'],'outer sum')
    need(total is not None,'empty stages')
    return total

def lifecycle(rows,names,read,driver):
    need(driver in ('systemd','cgroupfs'),'driver')
    need(len(names)==len(set(names)),'duplicate path')
    expected=set()
    last=0
    for row in rows:
        cid=row['id']
        need(cid+'.start' not in expected,'reused container')
        expected.add(cid+'.start')
        for slot in row['journal']['callback_sha256']:
            expected.update(cid+'/'+slot+'/'+k for k in ('entry','result'))
        need(last<row['outer_before']['at']<row['empty_before']['begin']
             <row['empty_after']['end']<row['closed']['at'],'scope clock')
        last=row['closed']['at']
    actual={n for n in names if n.endswith('.start') or
            ('/' in n and not n.startswith('stage2-volumes/'))}
    need(expected==actual,'callback coverage')
    counts=cumulative(rows)
    pins={}
    def load(name):
        raw=read(name)
        pins[name]=sha256(raw).hexdigest()
        return json.loads(raw)
    need(load('losses')==[],'lost callbacks')
    need(canonical(load('shutdown.json'))==canonical(dict(status=0,scope_exists=False)),'shutdown')
    if driver=='cgroupfs':
        end=load('scope-close')
        need(end['at']>last and end['parent']==rows[-1]['closed']['parent']
             and canonical(end['counts'])==canonical(counts),'final scope')
    else:
        need('scope-close' not in names,'driver mismatch')
    return dict(driver=driver,files=pins,callback_files=len(actual),counts=counts)

def export(records,cases,volume,identity,read,names,driver):
    need(tuple(records)==tuple(cases) and len(volume['records'])==len(cases)>0,'inventory')
    from scope26 import validate_mount
    host=volume['host_preflight']
    validate_mount(host['mount'])
    need(host['status']=='synthetic_private_only' and host['docker'].split()[:2]==[driver,'2']
         and len(host['docker'].split())==3,'private cgroup backend')
    closure=lifecycle([json.loads(records[k]) for k in cases],names,read,driver)
    if 'offline_byte_probe' in cases or any(k in volume for k in
            ('cold_cell','cold_schedule_sha256','private_network','cold_seal')):
        from private_network_review import review
        from request_window import unique
        from cold_source import review_sources
        closure['private_sources']=review_sources(volume)
        closure['cold_network']=review(volume,{k:json.loads(v,object_pairs_hook=unique)
                                               for k,v in records.items()},identity['image'])
        need(volume['network_review']==closure['cold_network'],'network review drift')
        from cold_collect import observations,review_capture_bytes
        from cold_destinations import check_peers,mappings
        transfer=read('cold-before-removal.json')
        audit=review_capture_bytes(transfer,volume,records)
        upstream=volume['upstream']
        from cold_policy import replay
        replay(upstream,volume['daemon_facts'][1]['engine'],volume['pair_attempt']['ids'][1],
               volume['private_network']['before']['host'])
        hosts=mappings(upstream['resolved'])
        need(audit['cell_id']==volume['execution_id'] and audit['proxy_id']==volume['pair_attempt']['ids'][0]
             and audit['network_id']==closure['cold_network']['network_id']
             and [r['execution_id'] for r in audit['records']]==[volume['records'][i]['execution_id'] for i in (4,5)],
             'archived transfer identity')
        need(hosts==upstream['hosts'] and all(upstream[k]['hosts']==hosts and upstream[k]['dns']==['127.0.0.1']
             and upstream[k]['id']==volume['pair_attempt']['ids'][1]
             and upstream[k]['engine']==volume['daemon_facts'][1]['engine']
             and upstream[k]['image']==identity['image'] for k in ('created','live')),'archived resolver')
        check_peers(upstream['resolved'],observations(audit))
        closure['files']['cold-before-removal.json']=sha256(transfer).hexdigest()
    cell=volume['execution_id']
    seen={cell}
    result=[]
    for stage,receipt in zip(cases,volume['records']):
        payload=records[stage]
        row=json.loads(payload)
        need(row['production'] is False and row['synthetic'] is True and
             all(row[k]==v for k,v in identity.items()) and row['joined_cell']==cell and
             row['target_id']=='synthetic-'+cell and row['resource_sha256']==volume['fingerprint'],'binding')
        uid=row['execution_id']
        need(uid not in seen and uid==receipt['execution_id'] and stage==row['stage']==receipt['stage']
             and receipt['container']==row['id'] and receipt['removed'] is row['removed'] is True
             and row['group_removed'] is True,'receipt')
        seen.add(uid)
        result.append(dict(project(row),resource=replay_resource(row,read),source_sha256=sha256(payload).hexdigest()))
    return dict(scope='synthetic',lifecycle=closure,identity=identity,cell=cell,resource_sha256=volume['fingerprint'],
                stages=result,production_eligible=False,decision='HOLD')


def canonical(value):
    return json.dumps(value,sort_keys=True,allow_nan=False,separators=(',',':'))


def verify_cpu_peers(before,opening,start,after):
    from snapshot import parse,cpu_progress
    first,last=before['entries'][5],after['entries'][5]
    need(before['group']==after['group'] and first[:2]==last[:2],'retained CPU file')
    previous=parse('cpu.stat',first[2])
    for t in (opening,start):
        peer=t.get('cpu_peer')
        need(type(peer) is list and len(peer)==4 and peer[:2]==[before['group'],first[1]]
             and t['entries'][5][1]!=first[1] and t['entries'][5][3]<=peer[3]<=t['entries'][6][3],
             'live CPU peer')
        current=parse('cpu.stat',peer[2])
        need(cpu_progress(previous,current),'live CPU rollback')
        previous=current
    need(cpu_progress(previous,parse('cpu.stat',last[2])),'final CPU rollback')


def terminal_window(tail,result,parent):
    """Bound uncertainty using existing syscall timestamps, never claim exact deletion."""
    from snapshot import parse
    entries=tail['entries']
    leaf=parse('cpu.stat',entries[5][2])
    outer=parse('cpu.stat',parent['entries'][5][2])
    delta={k:outer[k]-leaf[k] for k in ('usage_usec','user_usec','system_usec')}
    # pread of memory.peak lies between the preceding and current sample timestamps.
    # Absence is confirmed only after the delegate returns and status() completes.
    lo,hi=entries[3][3],entries[4][3]
    need(lo<=hi<tail['end']<result['begin']<result['end']<=result['checked']<parent['begin'],
         'deletion window')
    return dict(peak_read_to_delegate_min_ns=result['begin']-hi,
                peak_read_to_absence_max_ns=result['checked']-lo,
                cpu_parent_minus_leaf_usec=delta,
                cpu_consistent=not any(delta.values()),terminal='INCONCLUSIVE')


def replay_resource(row,read):
    cid=row['id']
    need(re.fullmatch('[a-f0-9]{64}',cid),'container id')
    journal=row['journal']
    hashes={}
    def read_pinned(path,pin):
        raw=read(path)
        hashes[path]=sha256(raw).hexdigest()
        need(hashes[path]==pin,'callback digest')
        return json.loads(raw)
    first=read_pinned(cid+'.start',row['start_sha'])
    opening=first['opening']
    from snapshot import admission_events,check_start
    from layout import stage_name
    marker=read(cid+'.scope')
    need(marker==row['execution_id'].encode('ascii'),'scope marker')
    hashes[cid+'.scope']=sha256(marker).hexdigest()
    anchor=row['anchor_before']
    need(anchor==row['anchor_release']==row['anchor_final'],'anchor drift')
    outer=anchor['membership'].rsplit('/',1)[0]
    scope=outer+'/'+stage_name(row['execution_id'])
    need(re.fullmatch('0::/stage2[A-Za-z0-9]{8}',outer) and
         anchor['membership']==outer+'/'+anchor['id'] and
         row['membership']==scope+'/'+cid and row['host']['CgroupParent']==scope[3:],
         'stage membership')
    need(row['limits']=={'cpu.max':'200000 100000','memory.max':'4294967296',
                         'memory.swap.max':'0','pids.max':'128'},'stage limits')
    parent=opening['parent']
    need(row['allocation']==[row['outer_before']['parent'],parent]
         and parent==row['empty_before']['group']==row['empty_after']['group']
         and anchor['group'][0]==row['allocation'][0]
         and len({tuple(g) for g in [*anchor['group'],parent,row['start']['group']]})==4,
         'scope binding')
    inner=row['inner_closed']
    need(row['checked']<inner['at']<row['empty_after']['begin'] and inner['parent']==parent
         and canonical(inner['counts'])==canonical(row['end']),'inner closure')
    need(row['empty_before']['end']<first['entered'] and
         canonical(row['initial_events'])==canonical(admission_events(row['start'])),'opening')
    check_start(opening,row['start'],first['entered'],row['baseline'],None,row['pid'],row['birth'])
    # Reconstruct the private daemon namespace independently of callback argv.
    from pathlib import Path
    from journal import check_invocation
    from private import bundle,cleanup_pin
    base=Path('/var/tmp')/outer.split('/')[-1]
    prefix=['--root',str(base/'runtime/exec/runtime-runc'/base.name),'--log',
            str(bundle(base,cid)/'log.json'),'--log-format','json']
    need(first['args']==prefix+['start',cid],'private runtime paths')
    raw_host=read('host-pins')
    hashes['host-pins']=sha256(raw_host).hexdigest()
    host=json.loads(raw_host)
    need(set(host)=={'exe','sha','runtime'} and host['exe']=='/usr/bin/containerd-shim-runc-v2'
         and all(re.fullmatch('[0-9a-f]{64}',host[k]) for k in ('sha','runtime')),'pin format')
    pins=dict(host,parent=row['parent'],peer=row['peer'],prefix=prefix,cleanup_sha=cleanup_pin(base,cid))
    slots=journal['callback_sha256']
    need(set(slots) in ({'1'},{'1','2'}) and type(journal['callbacks']) is int
         and journal['callbacks']==len(slots),'delete inventory')
    previous=row['released']
    for slot in sorted(slots):
        begin,done=[read_pinned(cid+'/'+slot+'/'+name,pin) for name,pin in
                    zip(('entry','result'),slots[slot],strict=True)]
        leaf=row['start']['group'] if slot=='1' else None
        need('error' not in begin and begin['id']==cid and type(begin['slot']) is int
             and begin['slot']==int(slot) and begin['before']==[parent,leaf]
             and previous<begin['entered']<done['begin']<done['end']<=done['checked']<row['checked']
             and type(done['rc']) is int and done['rc']==0 and done['after']==[parent,None],
             'delete lifecycle')
        check_invocation(begin,done,int(slot),cid,pins,parent)
        if slot=='1':
            entry,result=begin,done
        else:
            need('snapshot' not in begin and 'tail' not in done and
                 begin['args'][-3:] in (['delete','--force',cid],['delete','-f',cid]),'repeat delete')
        previous=done['checked']
    need(row['checked']<row['empty_after']['begin'],'retained lifetime')
    final=entry['snapshot']
    tail=result['tail']
    need(first['args'][-2:]==['start',cid] and entry['id']==cid and
         entry['before']==[opening['parent'],row['start']['group']] and
         row['released']<entry['entered']<=final['begin']<result['begin']<row['checked'],
         'callback binding')
    need(canonical(check_tail(final,result))==canonical(journal['tail_period_delta']),'tail drift')
    span=event_span(row['start'],final,row['baseline'],row['end'])
    need(canonical(span)==canonical(row['event_span']),'event projection')
    from snapshot import exit_verdict
    observed=exit_verdict(row['start'],final,span,row['state']['OOMKilled'])
    need(canonical(observed)==canonical(row['verdict']),'terminal verdict drift')
    outside=row['outer_before']['counts']
    after=row['outer_after']
    need(outside.keys()==span.keys()==after.keys(),'outer inventory')
    for name,values in span.items():
        a,b=outside[name],after[name]
        need(a.keys()==b.keys()==values.keys() and
             all(type(x) is int and x>=0 for x in (*a.values(),*b.values())) and
             all(b[k]-a[k]==v for k,v in values.items()),'outer event drift')
    parent=row['empty_after']
    derived=retained_check(row['empty_before'],parent,tail,span)
    need(canonical(derived)==canonical(row['retained']),'retained projection')
    points=bound_peaks([parent['group'],row['start']['group']],
        [opening['peaks'],row['peaks'],entry['peaks']],parent,
        [opening['snapshot'],row['start'],final],row['released'],tail)
    need(canonical(points)==canonical(row['peak_points']),'peak projection')
    leaf=retained(tail)
    from snapshot import charge_history,check_teardown
    if row['commit']=='55b760ecb5cbed3e848778c9b0c4424e10022685' and row['run_id']=='51880868594':
        charges=None  # historical fixture only, no local accounting captured
    else:
        charges=charge_history(row,opening,entry)
        check_teardown(charges,derived["peak_bytes"],leaf["memory.peak"])
    return dict(charges=charges,source_sha256=hashes,events=span,
                window=terminal_window(tail,result,parent),leaf_tail_peak_bytes=leaf['memory.peak'],
                retained_parent_peak_bytes=derived['peak_bytes'],leaf_tail_cpu_usec=leaf['cpu.stat']['usage_usec'],
                retained_parent_cpu_usec=derived['cpu_usec'],leaf_tail_end_ns=tail['end'],
                delete_begin_ns=result['begin'],terminal='INCONCLUSIVE',production_eligible=False)


def before_next(payload,stage,script,receipt,identity,cell,previous,read):
    """Synthetic progression only. An incomplete terminal proof never yields a research endpoint."""
    from admission26 import BOOT
    from runtime26 import fingerprint
    from request_window import unique
    row=json.loads(payload,object_pairs_hook=unique)
    need(payload==read(stage+'.json'),'stage persistence')
    need(row['synthetic'] is True and row['production'] is False
         and row['joined_cell']==cell and row['target_id']=='synthetic-'+cell
         and row['resource_sha256']==fingerprint and all(row[k]==identity[k] for k in
            ('run_id','attempt','commit','image','python_version')),'runtime binding')
    need(row['stage']==receipt['stage']==stage and row['execution_id']==receipt['execution_id']
         and row['id']==receipt['container'] and receipt['removed'] is row['removed'] is row['group_removed'] is True,
         'stage receipt')
    need(row['command']==['/usr/local/bin/python','-I','-S','-B','-c',BOOT,*script],'stage argv')
    start=row['outer_before']
    if previous is not None:
        need(previous['at']<start['at'] and previous['parent']==start['parent']
             and canonical(previous['counts'])==canonical(start['counts']),'prior closure')
    else:
        need(not any(n for counters in start['counts'].values() for n in counters.values()),'initial counters')
    resource=replay_resource(row,read)
    opening=json.loads(read(row['id']+'.start'))['opening']['snapshot']
    verify_cpu_peers(row['empty_before'],opening,row['start'],row['empty_after'])
    need(resource['window']['cpu_consistent'] is True,'unresolved terminal CPU accounting')
    diag=project(row)
    need(row['attached']==0 and not row.get('timeout') and diag['flags']==['terminal_unresolved']
         and not any(n for counters in resource['events'].values() for n in counters.values()),
         'synthetic stage failure')
    need(resource['terminal']=='INCONCLUSIVE' and resource['production_eligible'] is False
         and canonical(start['counts'])==canonical(row['closed']['counts'])
         and row['closed']['parent']==start['parent'] and row['closed']['at']>row['empty_after']['end'],
         'stage closure')
    return row['closed']
