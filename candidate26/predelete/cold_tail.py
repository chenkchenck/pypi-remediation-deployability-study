"""Host-only synthetic tail. Never import a downloaded module or deserialize bytecode."""
import base64,os,stat
from cold_install import check_tree
from cold_target import NAME,identity
from index_evidence import digest
from offline_plan import read
from onefile import pinned
from request_window import canonical,require

def scan(root,origin):
    return _scan(root,origin,65534)


def _scan(root,origin,uid):
    # A retained directory fd prevents symlink traversal if a path is replaced.
    tree=dict(files={},dirs=[])
    def visit(fd,prefix):
        before=os.fstat(fd)
        require(before.st_dev==origin[0] and before.st_uid==uid and
                (prefix or before.st_ino==origin[1]),'site identity')
        for name in sorted(os.listdir(fd)):
            path=prefix+name
            require(len(path)<=180 and path.isascii() and
                    len(tree['files'])+len(tree['dirs'])<80,'site bounds')
            st=os.stat(name,dir_fd=fd,follow_symlinks=False)
            folder=stat.S_ISDIR(st.st_mode)
            require(st.st_dev==origin[0] and st.st_uid==uid and
                    (folder or (stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=524288)),
                    'site member')
            flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
            child=os.open(name,flags|(os.O_DIRECTORY if folder else 0),dir_fd=fd)
            try:
                require(os.path.samestat(st,os.fstat(child)),'site race')
                if folder:
                    require(path.count('/')<3,'site depth')
                    tree['dirs'].append(path)
                    visit(child,path+'/')
                else:
                    with os.fdopen(os.dup(child),'rb') as f:data=f.read(524289)
                    require(len(data)==st.st_size,'site size')
                    tree['files'][path]=base64.b64encode(data).decode()
                require(st.st_ctime_ns==os.fstat(child).st_ctime_ns,'site drift')
            finally:os.close(child)
        require(before.st_ctime_ns==os.fstat(fd).st_ctime_ns,'site inventory drift')
    fd=os.open(root/'site',os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try:visit(fd,'')
    finally:os.close(fd)
    return tree


def installed(root,volume,version):
    url,size,pin=pinned(False)
    name=url.rsplit('/',1)[1]
    wheel=read(root/'offline_cache'/name)
    require(len(wheel)==size and digest(wheel)==pin,'site dependency')
    cell=dict(key=['synthetic',version],evidence={
        'report/downloads/'+name:base64.b64encode(wheel).decode()})
    tree=scan(root,volume['directories']['site'])
    check_tree(cell,tree)
    return tree


def confirm(root,schedule,row):
    from cold_schedule import ORDER
    volume=schedule.volume
    stage=row['stage']
    require(schedule.cursor in range(7,11) and stage==ORDER[schedule.cursor-1]
            and row['execution_id']==schedule.ids[stage] and row['removed'] is True
            and row['state']['ExitCode']==0 and row['state']['OOMKilled'] is False,'tail binding')
    schedule.handoff.check()
    version=schedule.head['python_version']
    if stage=='offline_byte_probe':
        from offline_probe import validate
        validate(row['stdout'],version)
        require('installed' not in volume,'premature install')
        return
    tree=installed(root,volume,version)
    if stage=='build_and_installation':
        require('installed' not in volume and row['stdout'].splitlines()[:2]==[
            'VERIFIED_ARTIFACT_SHA256='+identity()['artifact_sha256'],'INSTALLED_ARTIFACT_FILE='+NAME],
            'install identity')
        volume['installed']=tree
    else:
        require(tree==volume['installed'],'installed site changed')
        expected={'import_smoke_test':'IMPORT_SMOKE_MODULES=consumer','evidence_archival':'evidence_archival_ready'}
        require(row['stdout'].strip()==expected[stage],'tail output')
    row['site_sha256']=digest(canonical(tree))


def admit(root,schedule,stage):
    from cold_schedule import ORDER
    volume=schedule.volume
    require(volume.get('synthetic') is True and volume.get('production_eligible') is False
            and volume.get('tail_attempt')==dict(schedule=schedule.pin,status='incomplete')
            and volume['pair_attempt']['status']=='sealed' and schedule.handoff is not None
            and schedule.handoff.root==root and schedule.handoff.volume is volume
            and schedule.cursor in range(6,10) and ORDER[schedule.cursor]==stage,'tail scope')
    schedule.handoff.check()
    if schedule.cursor<8:
        require('installed' not in volume and scan(root,volume['directories']['site'])==dict(files={},dirs=[]),
                'nonempty site')
    else:
        require(installed(root,volume,schedule.head['python_version'])==volume['installed'],'prelaunch drift')
