"""Disposable closed fixture only. Unmount Docker's separate backing fs after exit."""
import os,re,shutil,subprocess,time
from pathlib import Path
from snapshot import need
from volume_guard import loop_device,detached

SIZE=2*1024**3

def mount_identity(lines,root,key):
    rows=[line for line in lines if line.split()[4]==str(root)]
    need(len(rows)==1 and not any(line.split()[4].startswith(str(root)+'/') for line in lines),'layer mounts')
    left,right=rows[0].split(' - ')
    fields=left.split()
    need(fields[2:4]==[key,'/'] and right.split()[0]=='ext4' and
         set(fields[5].split(','))>={'rw','nosuid','nodev'} and 'noexec' not in fields[5].split(','),'layer options')
    return rows[0]

def run_layers(*args,save,exercise_scoped,readers,**kwargs):
    import sys
    return inner(Path(sys.argv[2]),save,lambda:exercise_scoped(*args,readers=readers,**kwargs))

def inner(disk,save,run):
    need(os.geteuid()==0 and re.fullmatch('/var/tmp/stage2[A-Za-z0-9]{8}',str(disk))
         and disk.resolve()==disk and disk.lstat().st_uid==0 and disk.lstat().st_mode==0o40700,'disk scope')
    need(shutil.disk_usage(disk).free>SIZE+14*1024**3,'reserve incl scratch')
    root=disk/'data'
    backing=disk/'layers.ext4'
    root.mkdir(mode=0o700)
    with backing.open('xb') as f:
        os.posix_fallocate(f.fileno(),0,SIZE)
    def cmd(*a):subprocess.run(a,check=True,timeout=15)
    cmd('mkfs.ext4','-q','-F','-m','0',backing)
    def inspect(key):
        need(loop_device(root,backing)==key,'layer backing')
        return mount_identity(Path('/proc/self/mountinfo').read_text().splitlines(),root,key)
    cmd('mount','-t','ext4','-o','loop,nosuid,nodev,exec',backing,root)
    key=loop_device(root,backing)
    try:
        save('layer-mounted',dict(key=key,mount=inspect(key),size=SIZE,begin=time.monotonic_ns()))
        rows=run()
        if os.environ.get('S2_DELAY_UNMOUNT')=='55':
            # Synthetic timing control only, after daemon exit, no live target.
            begin=time.monotonic_ns()
            time.sleep(55)
            save('delayed-unmount',dict(begin=begin,end=time.monotonic_ns()))
        return rows
    finally:
        receipt=dict(key=key,mount=inspect(key),before=time.monotonic_ns())
        cmd('umount',root)
        need(not os.path.ismount(root) and detached(key) is True,'layer quarantine')
        save('layer-detached',dict(receipt,after=time.monotonic_ns(),detached=True))
