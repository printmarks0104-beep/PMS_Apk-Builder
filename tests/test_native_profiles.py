import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import pms_core as c

class NativePaymentProfilesTests(unittest.TestCase):
    def fixture(self, root):
        (root/'app/src/main').mkdir(parents=True)
        (root/'app/src/main/AndroidManifest.xml').write_text('<manifest package="com.mjr.singokey"></manifest>')
        (root/'Build-debug.ps1').write_text('param([switch]$Release)\n$debugPackage="com.mjr.singokey.debug"')
        (root/'Build-Windows-QA.ps1').write_text('param([switch]$Release)')
    def test_separate_ids_and_unsupported_sandbox(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.fixture(root)
            self.assertEqual(c.native_profile(root,'singokey-developer')[0],'com.mjr.singokey.debug')
            self.assertEqual(c.native_profile(root,'singokey-customer')[0],'com.mjr.singokey')
            with self.assertRaisesRegex(c.BuildError,'Payment Test unavailable'):
                c.native_profile(root,'singokey-sandbox')
    def test_developer_uses_debug_build_without_release_credentials(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.fixture(root)
            profile=c.native_profile(root,'singokey-developer')
            with patch.object(c.os,'name','nt'),patch.object(c,'tool',return_value='powershell.exe'),patch.object(c,'run') as run:
                c.build_source(root,'singokey-native',env={},native_variant=profile)
            self.assertNotIn('-Release',run.call_args.args[0])
            self.assertNotIn('-Sandbox',run.call_args.args[0])
    def test_sandbox_rejects_debug_or_live_endpoint(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'test.apk'
            profile=c.NATIVE_PROFILES['singokey-sandbox']
            sdk={'aapt':Path('aapt')}
            config={'mode':'test','endpoint':c.SANDBOX_ENDPOINT,'amountMinor':9900,'currency':'PHP','product':'TV_LIFETIME'}
            def write(value):
                with zipfile.ZipFile(p,'w') as z:z.writestr('assets/payment-profile.json',json.dumps(value))
            write(config)
            with patch.object(c,'apk_package',return_value=profile[0]),patch.object(c,'run',return_value='application-debuggable'):
                with self.assertRaisesRegex(c.BuildError,'debuggable'):c.verify_native_profile_apk(p,profile,sdk)
            with patch.object(c,'apk_package',return_value=profile[0]),patch.object(c,'run',return_value=''):
                c.verify_native_profile_apk(p,profile,sdk)
                write(dict(config,endpoint=c.SANDBOX_ENDPOINT+'-live'))
                with self.assertRaisesRegex(c.BuildError,'test-only'):c.verify_native_profile_apk(p,profile,sdk)
    def test_wrong_package_rejected(self):
        with patch.object(c,'apk_package',return_value='com.mjr.singokey'),patch.object(c,'run',return_value=''):
            with self.assertRaisesRegex(c.BuildError,'package mismatch'):
                c.verify_native_profile_apk(Path('test.apk'),c.NATIVE_PROFILES['singokey-sandbox'],{'aapt':Path('aapt')})

if __name__=='__main__':unittest.main()
