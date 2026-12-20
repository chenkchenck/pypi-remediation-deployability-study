"""Validate the second host channel independently of leaf notification order."""
import errno
import math
import select
from event_bounds import fields, unsigned


def need(value, reason):
    if not value:
        raise ValueError('reap '+reason)


def validate(r):
    s=r['reap_watch']
    b=r['exit_barrier']
    for k in ('container','execution_id','leaf_inode'):
        need(s[k]==r[k]==b[k] and type(s[k]) is type(b[k]) is type(r[k]),'identity')
    need(s['pid']==b['pid']==r['bootstrap_pid'] and type(s['pid']) is type(b['pid']) is int
         and s['production_eligible'] is False,'scope')
    desc=s['inodes']
    need(set(desc)=={'memory.events','pids.events','pids.current','cgroup.events'}
         and all(type(n) is int and n>0 for n in desc.values())
         and len({s['leaf_inode'],*desc.values()})==5,'descriptors')
    keys={'execution_id','container','leaf_inode','pid','production_eligible',
          'inodes','initial','armed','status'}
    times=[r['admitted_at'],b['armed'],s['armed'],r['before_release']['started'],r['release_requested_at']]
    need(fields(s['initial'])==fields(r['leaf_watch']['initial']),'initial')
    state=s['status']
    counts={}
    if state=='no_hup':
        times.append(s['finished'])
        keys.add('finished')
    else:
        keys.update({'woke','mask','raw'})
        need(type(s['mask']) is int and s['mask']==select.POLLHUP,'mask')
        times.append(s['woke'])
        raw=s['raw']
        sequence=['before','tasks','memory','pids','remaining','after']
        need(type(raw) is dict and set(raw)==set(sequence[:len(raw)]),'read order')
        initial=fields(s['initial'])
        active=False
        for k in ('before','after'):
            if k in raw:
                pop=fields(raw[k])
                need(pop.keys()==initial.keys() and pop['populated'] in (0,1)
                     and not pop.get('frozen',0),'population')
                active |= bool(pop['populated'])
        for k in ('tasks','remaining'):
            if k in raw:
                active |= bool(unsigned(raw[k]))
        for k in ('memory','pids'):
            if k not in raw:
                continue
            file=k+'.events'
            start,end=(fields(r[p]['counters'][file]) for p in ('parent_start','parent_end'))
            values=fields(raw[k])
            need(values.keys()==start.keys()==end.keys(),'counter schema')
            need(all(n<=end[key]-start[key] for key,n in values.items()),'parent bounds')
            counts[file]=values
        if state=='unavailable':
            keys.update({'failed_at','errno','error'})
            need(len(raw)<len(sequence) and type(s['errno']) is int and s['errno'] in
                 (errno.ENOENT,errno.ENODEV,errno.ESRCH) and type(s['error']) is str and s['error'],'loss')
            times.append(s['failed_at'])
        else:
            need(len(raw)==len(sequence) and state==('still_accounted' if active else 'empty_at_reap'),'state')
            keys.add('finished')
            times.append(s['finished'])
    times.append(r['parent_end']['t'])
    need(set(s)==keys and all(type(t) in (int,float) and math.isfinite(t) and t>=0 for t in times)
         and times==sorted(times),'clock or inventory')
    return counts
