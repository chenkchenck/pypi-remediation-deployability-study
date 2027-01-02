"""Owner-side recomputation. Kernel free notifications are distinct from runtime removal."""
from ledger import wire,need

def close(get,d,x,late):
    cid=d['id']
    parent=d['empty_before']['group']
    leaf=d['start']['group']
    pins=get('host-pins')
    need(parent==d['empty_after']['group'] and parent!=leaf,'scope drift')
    previous=d['released']
    for slot in (1,2):
        base=f'{cid}/{slot}/'
        entry,end=get(base+'entry'),get(base+'result')
        caller=entry['caller']
        need(entry['id']==caller['cid']==cid and entry['runtime']==pins['runtime']
             and caller['exe']==pins['exe'] and caller['sha']==pins['sha'],'callback caller')
        need(type(entry['slot']) is int and entry['slot']==slot and 'error' not in entry
             and entry['before']==[parent,leaf if slot==1 else None]
             and end['after']==[parent,None] and type(end['rc']) is int and end['rc']==0,'callback status')
        need(previous<entry['entered']<end['begin']<end['end']<=end['checked']<d['checked']
             <d['empty_after']['begin'],'callback order')
        previous=end['checked']
        if slot==1:
            snap=entry['snapshot']
            tail=end['tail']
            need(snap['group']==tail['group']==leaf and entry['entered']<=snap['begin']<snap['end']
                 <=tail['begin']<tail['end']<end['begin'],'leaf timeline')
            first=end
        else:
            need('snapshot' not in entry and 'tail' not in end and
                 entry['args'][-3:] in (['delete','-f',cid],['delete','--force',cid]),'repeat deletion')
    lo,hi=[item[3] for item in tail['entries'][3:5]]
    need(lo<=hi<tail['end'],'tail clock')
    def sample(s):
        return {k:int(n) for k,n in (line.split() for line in s['entries'][5][2].splitlines())}
    a,b=sample(tail),sample(d['empty_after'])
    delta={k:b[k]-a[k] for k in ('usage_usec','user_usec','system_usec')}
    expected=dict(peak_read_to_delegate_min_ns=first['begin']-hi,
                  peak_read_to_absence_max_ns=first['checked']-lo,
                  cpu_parent_minus_leaf_usec=delta,cpu_consistent=not any(delta.values()),
                  terminal='INCONCLUSIVE')
    need(wire(expected)==wire(x['window']) and x['leaf_tail_end_ns']==tail['end']
         and x['leaf_tail_cpu_usec']==a['usage_usec'] and x['retained_parent_cpu_usec']==b['usage_usec'],
         'derived deletion window')
    fields=list(map(int,late['reader'].splitlines()[1].split()[1:]))
    return dict(confirmed_absent_ns=first['checked'],repeat_checked_ns=previous,
                memory_free_minus_absence_ns=fields[17]-first['checked'],
                pid_free_minus_absence_ns=fields[18]-first['checked'],
                peak_after_tail_bytes=fields[7]*late['page']-x['leaf_tail_peak_bytes'],
                peak_after_offline_bytes=(fields[7]-fields[12])*late['page'],window=expected)
