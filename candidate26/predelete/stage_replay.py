"""No execution of archived inputs. Same-host pins have synthetic scope only."""
import sys,json,os
from pathlib import Path
from hashlib import sha256
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from delayed_review import NINE,context,review
from snapshot import need
from request_window import unique

def replay(root,identity,*,cold=False,deadline=False,pressure=False):
    def read(name):
        p=root/name
        need(p.resolve()==p and root in p.parents and p.is_file(),'file')
        return p.read_bytes()
    def parse(name):return json.loads(read(name),object_pairs_hook=unique)
    volume=parse('volume')
    need(volume['synthetic'] is True and volume['production_eligible'] is False and
         volume['cleanup'] is True and volume['detached'] is True,'volume')
    need('layer_trial.py' in read('pins').decode(),'layer pin')
    def verify_layers():
        from layer_trial import mount_identity,SIZE
        before=parse('layer-mounted')
        after=parse('layer-detached')
        mount=Path(volume['quarantine']).parent/'data'
        need(before['key']==after['key']!=volume['loop'] and before['size']==SIZE and
             before['begin']<parse('before-unmount')<parse('after-unmount')<parse('after-daemon')
             <after['before']<after['after']<parse('before-layer-release') and after['detached'] is True,'layer order')
        for record in (before,after):
            mount_identity([record['mount']],mount,record['key'])
    verify_layers()
    released=parse('cell-released')
    need(type(released) is int and parse('before-layer-release')<parse('after-layer-release')<released,'release order')
    if (root/'delayed-unmount').exists():
        d=parse('delayed-unmount')
        need(parse('after-daemon')<d['begin'] and d['end']-d['begin']>=55000000000
             and d['end']<parse('layer-detached')['before'],'delay order')
    from cold_schedule import ORDER,replay_commands
    need(type(cold) is bool and cold==('cold_cell' in volume),'fixture selection')
    stages=ORDER if cold else NINE
    need(type(deadline) is bool and not (cold and deadline),'control selection')
    need(type(pressure) is bool and not (pressure and (cold or deadline)),'pressure selection')
    if pressure:
        from pressure import NAMES
        stages=NINE+NAMES
        need(not (root/'delayed-unmount').exists(),'unexpected delay')
    if deadline:
        from deadline import NAME
        stages=NINE+(NAME,)
        need(not (root/'delayed-unmount').exists(),'unexpected delay')
    if cold:
        need(not (root/'delayed-unmount').exists(),'unexpected delay')
        from cell_window import review as review_clock
        review_clock(parse('cold-timing'),parse,released)
        commands=replay_commands(volume,identity)
    else:
        commands=parse('plan')['commands']|parse('online-commands')
    from receipt_diagnostics import export,canonical
    records={s:read(s+'.json') for s in stages}
    names=[str(p.relative_to(root)) for p in root.rglob('*') if p.is_file()]
    derived=export(records,stages,volume,identity,read,names,'cgroupfs')
    need(canonical(derived)==canonical(parse('measurement.json')) and derived['decision']=='HOLD'
         and derived['production_eligible'] is False,'cold measurement' if cold else 'closed measurement')
    if deadline:
        last=derived['stages'][-1]
        need(last['measurement_validity']=='review' and last['installation_endpoint'] is last['import_endpoint'] is None
             and {'timeout','host_kill_acknowledged','termination_without_oom_proof'}<=set(last['flags']),'deadline classification')
    docs={}
    pins={}
    need({p.name for p in root.glob('late-*')}=={'late-'+s+'.json' for s in stages},'late inventory')
    build=None
    for s in stages:
        r=parse(s+'.json')
        m=parse('late-'+s+'.json')
        need(m['production_eligible'] is False and m['scope']=='synthetic-only' and
             m['container']==r['id'] and m['execution']==r['execution_id'] and
             m['stage']==s and m['group']==r['start']['group'] and m['run']==r['run_id']
             and m['attempt']==r['attempt'] and m['commit']==r['commit'],'observer context')
        if cold:
            from stage_probe import loaded_programs
            loaded_programs(m,r)
        current=m['reader_sha256'],m['abi']
        if build is None:build=current
        need(current==build,'observer build changed')
        from teardown_trial import reader_window
        window,transcript=reader_window(m)
        need(window==m['link_window'] and transcript==m['reader'],'observer substitution')
        need(type(m['cell_released_ns']) is int and type(m['signal_ns']) is int and
             m['cell_released_ns']==released<=m['signal_ns']<window['closing_ns'],'observer release')
        doc=dict(context=context(r,read(s+'.json')),scope=m['scope'],armed_ns=m['bound_ns'],
                 joined_ns=window['closing_ns'],reader_exit=m['reader_exit'],reader=m['reader'],page=m['page'])
        docs[s]=json.dumps(doc,sort_keys=True).encode()
        pins[s]=sha256(docs[s]).hexdigest()
    result=review(read,volume['records'],identity,volume['execution_id'],commands,docs,pins,with_probe=cold,deadline=deadline,pressure=pressure)
    return dict(result,pin_source='synthetic-same-host',pins=pins)

if __name__=='__main__':
    ident=dict(run_id=os.environ['GITHUB_RUN_ID'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],
               commit=os.environ['GITHUB_SHA'],python_version=os.environ['FIXTURE_PYTHON'],image=sys.argv[2])
    need(sys.argv[3:] in ([],['--closed-deadline'],['--closed-pressure']),'mode')
    result=replay(Path(sys.argv[1]).resolve(),ident,deadline=sys.argv[3:]==['--closed-deadline'],pressure=sys.argv[3:]==['--closed-pressure'])
    print(json.dumps(result,sort_keys=True))
