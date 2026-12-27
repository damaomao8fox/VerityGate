"""Windows ACL acceptance is conservative; no external account login required."""
import os
import tempfile
from pathlib import Path
import unittest
from scripts.windows_private_acl import owner_only_sddl, PrivateAclError, verify_private
from scripts import agent_work_order as operator

SID="S-1-5-21-10-20-30-1001"

class DescriptorRules(unittest.TestCase):
    def test_private_descriptor_allowlist(self):
        for flags,directory in [("OICI",True),("",False)]:
            base=f"O:{SID}D:P(A;{flags};FA;;;{SID})(A;{flags};FA;;;SY)"
            self.assertTrue(owner_only_sddl(base,SID,directory=directory))
            for bad in (
                base.replace("D:P","D:"),
                base.replace(";;;SY",";;;WD"),
                base.replace(";;;SY",";;;S-1-5-21-10-20-30-1002"),
                base.replace("O:"+SID,"O:BA"),
                base+"(A;;FR;;;BU)",
                base.replace("(A;","(OA;"),
                base.replace(";FA;",";FR;"),
                base.replace(";"+flags+";",";"+flags+"ID;"),
                f"O:{SID}D:NO_ACCESS_CONTROL",
            ):
                self.assertFalse(owner_only_sddl(bad,SID,directory=directory),bad)

@unittest.skipUnless(os.name=="nt","Windows native ACL calls; Linux descriptor control tested separately")
class NativeWindows(unittest.TestCase):
    def test_actual_private_create_and_control_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            private=operator._create_private_dir(Path(tmp)/"private")
            verify_private(private,directory=True)
            file=private/"synthetic.json"
            operator._write_new(file,{"synthetic":True})
            verify_private(file,directory=False)
            self.assertEqual(operator._read_json(file),{"synthetic":True})

    def test_wrong_type_and_ordinary_inherited_path_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            private=operator._create_private_dir(Path(tmp)/"private")
            # This child inherits the private DACL; it is not an explicitly
            # protected directory. The helper rejects unsupported ACL forms.
            inherited=private/"ordinary"
            inherited.mkdir()
            with self.assertRaises(PrivateAclError):verify_private(inherited,directory=True)
            with self.assertRaises(PrivateAclError):verify_private(private,directory=False)
