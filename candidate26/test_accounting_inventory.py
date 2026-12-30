import unittest,struct
from accounting_inventory import inspect
def fixture():
    names=b'\0page_counter\0watermark\0pids_css_free\0'
    data=struct.pack('<9I',1,4<<24|1,8,14,1,0,24,12<<24|1,2)
    return struct.pack('<HBBIIIII',0xeb9f,1,0,24,0,len(data),len(data),len(names))+data+names
class Inventory(unittest.TestCase):
    def test_names(self):
        r=inspect(fixture())
        self.assertEqual(r['structures'],{'page_counter':[['watermark']]})
        self.assertEqual(r['callbacks'],['pids_css_free'])
    def test_bad(self):
        data=fixture()
        for invalid in [data[:-1],data+b'\0',data[:31]+bytes([31])+data[32:]]:
            with self.assertRaises(ValueError):inspect(invalid)
