"""Owner-side transaction core. Trusted controller supplies pinned public keys and run facts.
No web endpoint, candidate code, signing facility, or ability to launch a workflow.
"""
import hashlib,json,time,re,fcntl,os
from pathlib import Path

def need(ok,message):
    if not ok:raise ValueError(message)

def wire(data):
    return json.dumps(data,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

def digest(data):
    return hashlib.sha256(wire(data)).hexdigest()
