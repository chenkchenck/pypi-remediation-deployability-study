"""Read only the dedicated synthetic install volume. Do not import its content."""
import base64
import json
import os
import stat


def read_tree(path,owner):
    dirs=[]
    files={}
    root=os.open(path,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    device=os.fstat(root).st_dev
    def visit(fd,prefix):
        node=os.fstat(fd)
        if node.st_dev!=device or node.st_uid!=owner:
            raise ValueError('directory identity')
        names=os.listdir(fd)
        if len(names)>40:
            raise ValueError('directory size')
        for name in sorted(names):
            if len(files)+len(dirs)>=48 or not name.isascii() or len(name)>100:
                raise ValueError('entry bound')
            before=os.stat(name,dir_fd=fd,follow_symlinks=False)
            directory=stat.S_ISDIR(before.st_mode)
            if not (directory or stat.S_ISREG(before.st_mode)):
                raise ValueError('unexpected type')
            item=os.open(name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|
                         (os.O_DIRECTORY if directory else 0),dir_fd=fd)
            try:
                s=os.fstat(item)
                if not os.path.samestat(s,before) or s.st_dev!=device or s.st_uid!=owner:
                    raise ValueError('entry identity')
                if directory:
                    if prefix:
                        raise ValueError('unexpected depth')
                    dirs.append(name)
                    visit(item,name+'/')
                else:
                    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_size>4096:
                        raise ValueError('unsafe file')
                    content=os.pread(item,4097,0)
                    if len(content)!=s.st_size:
                        raise ValueError('short read')
                    files[prefix+name]=base64.b64encode(content).decode()
                end=os.fstat(item)
                if s.st_ctime_ns!=end.st_ctime_ns:
                    raise ValueError('entry changed')
            finally:
                os.close(item)
        if node.st_ctime_ns!=os.fstat(fd).st_ctime_ns:
            raise ValueError('directory changed')
    try:
        visit(root,'')
    finally:
        os.close(root)
    return dict(dirs=dirs,files=files)


if __name__=='__main__':
    if os.getuid()!=65534 or not os.statvfs('/evidence').f_flag & os.ST_RDONLY:
        raise ValueError('read-only scope')
    print(json.dumps(read_tree('/evidence',65534),sort_keys=True))
