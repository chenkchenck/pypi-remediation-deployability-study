"""Exercise the real C control flow with no BPF or container access."""
import subprocess as sp
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from teardown_trial import release_pipe

STUB=r"""
#include <stdlib.h>
#include <time.h>
typedef unsigned long long word;
int usleep(unsigned int ignored){return 0;}
static int detached;

void *bpf_object__open_file(const char *p,const void *v){return (void*)p;}
long libbpf_get_error(const void *p){return 0;}
int bpf_object__load(void *p){return 0;}
void *bpf_object__find_program_by_name(const void *p,const char *n){return (void*)n;}
void *bpf_program__attach(const void *p){return (void*)p;}
int bpf_object__find_map_fd_by_name(const void *p,const char *n){return 1;}
int bpf_map_lookup_elem(int fd,const void *key,void *v){
    word *row=v;
    row[0]=432;row[1]=row[2]=row[6]=row[11]=1;
    static word t;
    if(!t){
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC,&now);
        t=(word)now.tv_sec*1000000000ULL+now.tv_nsec;
    }
    row[16]=row[17]=row[18]=t;
    row[19]=77;
    char *fault=getenv("FAULT");
    switch(fault ? atoi(fault) : 0){
        case 1: row[6]=row[17]=0;break;
        case 2: row[2]=2;break;
        case 3: row[10]=1;break;
        case 4: row[18]=0;break;
        case 5: row[11]=row[16]=0;break;
        case 6: row[9]=detached;break;
        case 7: row[2]=detached;break;
        case 8: row[17]=(word)-1;break;
    }
    return 0;
}
int bpf_link__destroy(void *p){detached=1;return 0;}
void bpf_object__close(void *p){}
"""

class Pipe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder=TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        root=Path(folder.name)
        cls.reader=root/'stub'
        (root/'stub.c').write_text(STUB)
        sp.run(['gcc','-Wall','-Werror',Path(__file__).with_name('teardown_reader.c'),
                root/'stub.c','-o',cls.reader],check=True)
    def test_only_committed_owner(self):
        for committed in (False,True):
            with self.subTest(committed=committed),sp.Popen([self.reader,'--cell'],stdin=sp.PIPE,stdout=sp.PIPE) as p:
                self.assertEqual(p.stdout.readline(),b'BOUND 432\n')
                owner=SimpleNamespace()
                if committed:owner.cell_released_ns=123
                trace={}
                release_pipe(trace,p,owner)
                self.assertEqual(p.wait(timeout=3),0 if committed else 6)
                data=p.stdout.read()
                self.assertEqual(b'FINAL ' in data,committed)
                self.assertEqual(b'PARTIAL 432 1 1 ' in data,not committed)
                self.assertEqual('signal_ns' in trace,committed)
    def test_bad_signal(self):
        for data in (b'X',b'DD',b'D\n'):
            r=sp.run([self.reader,'--cell'],input=data,capture_output=True,timeout=3)
            self.assertEqual(r.returncode,6)
            self.assertNotIn(b'FINAL',r.stdout)
            self.assertIn(b'PARTIAL 432 1 1 ',r.stdout)
            from teardown_trial import reader_window
            raw=r.stdout.decode()
            t=int(raw.splitlines()[1].split()[1])
            with self.assertRaisesRegex(RuntimeError,'reader transcript'):
                reader_window(dict(reader_raw=raw,bound_ns=t,joined_ns=2**63,binding='BOUND 432'))
    def test_incomplete_callbacks(self):
        for fault in range(1,9):
            with self.subTest(fault=fault):
                r=sp.run([self.reader,'--cell'],input=b'D',env={'FAULT':str(fault)},
                         capture_output=True,timeout=3)
                self.assertEqual(r.returncode,7)
                self.assertIn(b'PARTIAL 432 ',r.stdout)
                self.assertNotIn(b'FINAL',r.stdout)
    def test_dead_reader(self):
        with sp.Popen([self.reader,'--invalid'],stdin=sp.PIPE) as p:
            self.assertEqual(p.wait(timeout=3),5)
            with self.assertRaisesRegex(RuntimeError,'observer exited'):
                release_pipe({},p,SimpleNamespace(cell_released_ns=123))
