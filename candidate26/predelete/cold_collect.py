"""Synthetic host only. Build a transport projection without rewriting retired receipts."""
import base64,json,re
from request_window import require,unique,canonical
from index_evidence import digest
from cold_runner import preserve,verify_origin,assess
from isolated_transfer import read,ROUTES
import cold_cache


def project(link):
    schedule=link.schedule
    h=schedule.head
    schedule.verify(schedule.volume,h['image'])
    require(schedule.cursor==6 and len(schedule.client_receipts)==2 and
            schedule.volume['pair_attempt']['status']=='incomplete','collector order')
    common=dict(attempt=h['attempt'],commit=h['commit'],image=h['manifest'],fingerprint=h['resource_sha256'],
                synthetic=True,production_eligible=False,admission_probe=True,proxy_id=link.proxy,
                network_id=link.nid,proxy_ip='172.30.0.2',cold_manifest=schedule.doc)
    cell=dict(common,cell_id=h['cell'],run_id=h['run_id'],proxy_removed=False,records=[],
              key=['synthetic-'+h['cell'],h['python_version'],'linux/amd64'])
    for raw,identity in zip(schedule.client_receipts,schedule.doc['bindings'],strict=True):
        row=json.loads(raw,object_pairs_hook=unique)
        require(row['image']==h['image'] and row['resource_sha256']==h['resource_sha256']
                and row['joined_cell']==h['cell'] and row['production'] is False
                and row['removed'] is True and all(row[k]==common[k] for k in
                ('proxy_id','proxy_ip','network_id','commit','attempt','synthetic')),'host transport identity')
        record=dict(common,**identity,container=row['id'],removed=True,context=row['context'],
                    proxy_during=row['proxy_during'],state=row['state'],host_receipt_sha256=digest(raw))
        if identity['stage']=='dependency_resolution':
            for k in ('report_b64','report_sha256','report','frozen_dependencies'):record[k]=row[k]
        cell['records'].append(record)
    schedule.bind_clients(cell)
    verify_origin(cell)
    return cell


def observations(cell):
    def raw(path):return base64.b64decode(cell['evidence'][path],validate=True)
    result=[]
    for r in cell['records']:
        for line in raw('audit/executions/'+r['execution_id']+'.jsonl').splitlines():
            event=json.loads(line,object_pairs_hook=unique)
            if event['action']=='cache_hit':continue
            key=event['connection']
            require(event['action']=='fetched_and_cached' and re.fullmatch('[0-9a-f]{32}',key)
                    and len(result)<len(ROUTES) and event['url']==ROUTES[len(result)][0],'collector route')
            prefix='audit/cold/'+key
            tls=json.loads(raw(prefix+'.tls'),object_pairs_hook=unique)
            require(tls['context']==r['context'] and tls['window']['connection']==key
                    and tls['peer']['url']==event['url'],'collector window')
            result.append((r['context'],key,tls['peer'],raw(prefix+'.body')))
    require(len(result)==len(ROUTES),'collector coverage')
    return result


def collect(link,save):
    """Only after both pidfds have reported clean exits, before container removal."""
    root=link.root
    cell=project(link)
    preserve(root,cell)
    cache=root/'proxy'
    before=cold_cache.inventory(cache)
    cell['cache_sidecars']={k:base64.b64encode(read(cache,k+'.sha256',4096)).decode()
                            for k in cold_cache.layout()}
    cell['cache_payloads']=cold_cache.after_stop(cache,before)
    # trial.save writes json.dump defaults. Keep the pre-assessment bytes bound
    # to the host volume even though assess() adds derived fields to cell.
    volume=link.schedule.volume
    require('cold_capture_sha256' not in volume,'capture reuse')
    pin=digest(json.dumps(cell,allow_nan=False).encode('ascii'))
    save('cold-before-removal.json',cell)
    assess(cell)
    result=observations(cell)
    from cold_destinations import check_peers
    check_peers(link.schedule.volume['upstream']['resolved'],result)
    link.windows.finish(link.schedule.doc,result)
    require(before==cold_cache.inventory(cache),'collector cache drift')
    volume['cold_capture_sha256']=pin
    return cell,result


def review_capture_bytes(raw,volume,receipts):
    """Check the retired copy before it can enter the measurement manifest."""
    require(digest(raw)==volume['cold_capture_sha256'],'retired capture drift')
    audit=json.loads(raw,object_pairs_hook=unique)
    verify_origin(audit)
    require(len(audit['records'])==2,'retired capture inventory')
    for row,stage in zip(audit['records'],('dependency_resolution','dependency_acquisition'),strict=True):
        payload=receipts[stage]
        require(row['host_receipt_sha256']==digest(payload),'retired host digest')
        host=json.loads(payload,object_pairs_hook=unique)
        require(row['stage']==host['stage']==stage and row['container']==host['id']
                and all(canonical(row[k])==canonical(host[k]) for k in
                        ('execution_id','state','proxy_during','context')),'retired client drift')
    assess(audit)
    return audit
