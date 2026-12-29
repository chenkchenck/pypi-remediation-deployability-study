"""Offline counterexamples on a verified synthetic replay. No production authority."""
import copy,csv,io,json,sys,zipfile
from pathlib import Path
import replay_cold as replay
from outcome_guard import review,require,sha
from measurement_review import combine


def challenges(raw,out):
    source=(out/'synthetic-replay.jsonl').read_bytes()
    table=(out/'synthetic-replay.csv').read_bytes()
    report=replay.archive.decode((out/'measurement.json').read_bytes())
    records=[replay.archive.decode(line) for line in source.splitlines()]
    expected={(r['target_id'],r['python_version'],replay.PLATFORM):r for r in records}
    review(source,table,expected)
    require(sha(source)==report['source_sha256'] and sha(table)==report['csv_sha256'],'replay identity')
    data=(raw/f'{replay.ART}.zip').read_bytes()
    require(sha(data)==replay.PIN,'source identity')
    def reject(fn,reason):
        try:fn()
        except ValueError as exc:
            require(str(exc)==reason,'wrong reason '+str(exc))
            print('REJECT',reason)
        else:raise RuntimeError('accepted '+reason)
    def csv_change(field):
        rows=list(csv.reader(io.StringIO(table.decode('utf-8-sig'),newline='')))
        rows[1][rows[0].index(field)]='failed'
        buf=io.StringIO(newline='')
        csv.writer(buf).writerows(rows)
        return buf.getvalue().encode()
    for field in ('install','build','import_smoke_test'):
        reject(lambda:review(source,csv_change(field),expected),'CSV mismatch '+field)
    reject(lambda:review(source,table.splitlines(keepends=True)[0],expected),'missing CSV key')
    reject(lambda:review(source+source,table,expected),'duplicate key')
    reject(lambda:review(source.splitlines(keepends=True)[0],table,expected),'missing key')
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for k,result in expected.items():
            c=replay.archive.decode(z.read('cold-probe/'+k[1]+'.json'))
            c['records']=c['records'][:6]+c['records'][7:]
            c['pipeline']=result
            def check():return combine(c,result,sha(source),proxy=True)
            base=check()
            require(base==next(r for r in report['measurement_reviews'] if tuple(r['key'])==k),'host crosswalk')
            print('CONTROL',k[1])
            for field,value in [('run_id','1'),('attempt','2'),('stdout','altered'),('execution_id','wrong')]:
                row=c['records'][7]
                old=row[field]
                row[field]=value
                reject(check,'host log binding')
                row[field]=old
    for field,value in [('statistical_endpoint',0),('statistical_endpoint',1),
                        ('production_eligible',True),('measurement_validity','PASS')]:
        changed=copy.deepcopy(report)
        changed['measurement_reviews'][0][field]=value
        reject(lambda:replay.prohibit_analysis(changed),'measurement promotion')


if __name__=='__main__':
    challenges(Path(sys.argv[1]),Path(sys.argv[2]))
