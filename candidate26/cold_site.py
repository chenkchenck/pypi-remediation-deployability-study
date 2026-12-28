"""Bounded static inspection of a read-only synthetic installation. Never import it."""
import base64,json,os,stat
from pathlib import Path


def scan(root):
    device=root.stat().st_dev
    result={'files':{},'dirs':[]}
    def visit(folder):
        for p in sorted(folder.iterdir()):
            name=p.relative_to(root).as_posix()
            st=p.lstat()
            if (st.st_dev!=device or st.st_uid!=os.getuid() or len(name)>180 or
                not name.isascii() or len(result['dirs'])+len(result['files'])>=80):
                raise ValueError('site bounds')
            if stat.S_ISDIR(st.st_mode):
                if len(p.relative_to(root).parts)>3:raise ValueError('site depth')
                result['dirs'].append(name)
                visit(p)
            else:
                if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size>524288:
                    raise ValueError('site file')
                result['files'][name]=base64.b64encode(p.read_bytes()).decode()
    visit(root)
    return result


if __name__=='__main__':
    root=Path('/evidence')
    if os.getuid()!=65534 or not os.statvfs(root).f_flag & os.ST_RDONLY:
        raise ValueError('observer mount')
    print(json.dumps(scan(root)))
