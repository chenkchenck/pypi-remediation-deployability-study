"""Offline owner-side evidence checks. No candidate imports or code execution."""
import csv
import io
import json
import datetime as dt
from collections import Counter
from ledger import need, wire
from verify import readzip, sha

PINS = {
    'p2':'0c67c1c3badf7ba15f90205fa7a1d8718bcaeff9fbec8c91723f1b756b087617',
    'sap':'bf800925806491720e435eb5d91ca3d2c2190be7b8986623a247001a37422cd8',
    'images':'989d8b05d82fb81b7234fa4362fa2b6221004475593979a1905934126c3463be',
    'resources':'3765103dd7ab84439d73f88da54e87655bd3cf68bfa4818fa93e59231ac427ff',
    'plan':'043628c10f5c1503d7c03ccf2ae401d21a10ade62d7e390c0d34e453381684b6',
}
KEY = ('target_id','python_version','platform_profile')


def unique(pairs):
    obj = dict(pairs)
    need(len(obj)==len(pairs),'duplicate JSON key')
    return obj


def decode(data):
    obj = json.loads(data,object_pairs_hook=unique)
    wire(obj)  # Reject nonfinite numbers, including overflow.
    return obj
