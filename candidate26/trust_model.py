"""Offline protocol model. NEVER issues credentials. No production trust store."""
import sqlite3
from review import require

FIELDS='commit release sap p2 images resources validator rules plan network pilot pilot_run pilot_attempt workflow run attempt shard execution'.split()
GATES=['ci','network','audit','pilot']+[f'PG{i:02}' for i in range(1,13)]

def check_fixture(observed,expected,now):
    require(expected['scope']=='synthetic' and observed.get('scope')=='synthetic','production disabled')
    require(set(observed)==set(expected)==set(FIELDS)|{'scope','checks','events','issued','expires','id'},'schema')
    for k in FIELDS+['id','issued','expires']:
        require(type(observed[k]) is type(expected[k]) and observed[k] and observed[k]==expected[k],k)
    require(expected['issued']<=now<expected['expires']<=expected['issued']+86400,'expired')
    require(observed['checks']==expected['checks']==dict.fromkeys(GATES,'PASS'),'gate')
    require(observed['events']==expected['events'] and set(observed['events'])==
            {'memory.events','pids.events','runtime','cleanup'},'evidence')

def initialize(path):
    with sqlite3.connect(path) as db:
        db.execute('CREATE TABLE spent(id TEXT PRIMARY KEY, run TEXT UNIQUE NOT NULL)')

def simulate(path,observed,expected,now):
    check_fixture(observed,expected,now)
    try:
        with sqlite3.connect(path) as db:
            db.execute('INSERT INTO spent VALUES (?,?)',(expected['id'],expected['run']))
    except sqlite3.IntegrityError as exc:raise ValueError('replay') from exc
    return 'synthetic-only'

def production(*args,**kwargs):
    raise PermissionError('independent verification unavailable')
