"""No GUI, credentials or actual child processes; runtime metadata and guards only."""
import contextlib,io,json,sys,types,unittest
from unittest.mock import patch
import vaultkit as v

class RuntimeGuard(unittest.TestCase):
    def test_old_python_before_any_sensitive_handler(self):
        cmds=(['seal','not-a-real-file','-o','not-a-real-out','--id','SYNTHETIC'],['unseal','not-a-real-file'],['view','not-a-real-file'],['capture','--id','SYNTHETIC','-o','not-a-real-out'],['exec','--label','synthetic','--','must-not-start'])
        for args in cmds:
            with patch.object(v.sys,'version_info',(3,9,6)),patch.object(v,'_tk_dialog',side_effect=AssertionError('GUI forbidden')),patch.object(v,'_osascript_ask',side_effect=AssertionError('fallback forbidden')),contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(v.main(args),203)
                self.assertIn('vaultkit-error: 203',err.getvalue());self.assertIn('unsupported Python',err.getvalue())
    def test_old_tk_before_tk_create_and_no_fallback(self):
        import tkinter as tk
        with patch.object(tk,'TkVersion',8.5),patch.object(tk,'TclVersion',8.5),patch.object(tk,'Tk',side_effect=AssertionError('GUI forbidden')) as root,patch.object(v,'_ensure_tcl_env'),patch.object(v.sys,'platform','darwin'),patch.object(v,'_dialog_backend',return_value=''),patch.object(v,'_osascript_ask',side_effect=AssertionError('fallback forbidden')) as osa:
            with self.assertRaisesRegex(v.VaultKitError,'unsupported Tcl/Tk'):v.dialog_ask('synthetic','synthetic',hidden=True)
            self.assertFalse(root.called);self.assertFalse(osa.called)
    def test_tcl_old_or_unknown_fails_and_modern_eligible(self):
        for tk in (types.SimpleNamespace(TkVersion=9.0,TclVersion=8.5),types.SimpleNamespace(TkVersion=8.6),types.SimpleNamespace(TkVersion='unknown',TclVersion=9.0)):
            with self.assertRaises(v.VaultKitError):v._require_tk_runtime(tk)
        for version in (8.6,9.0):v._require_tk_runtime(types.SimpleNamespace(TkVersion=version,TclVersion=version))
    def test_runtime_check_modern_no_gui(self):
        import tkinter as tk
        with patch.object(tk,'Tk',side_effect=AssertionError('no GUI')) as root,contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(v.main(['runtime-check']),0);self.assertTrue(json.loads(out.getvalue())['full_gui_eligible']);self.assertFalse(root.called)
    def test_runtime_check_old_no_gui(self):
        import tkinter as tk
        with patch.object(v.sys,'version_info',(3,9,6)),patch.object(tk,'TkVersion',8.5),patch.object(tk,'TclVersion',8.5),patch.object(tk,'Tk',side_effect=AssertionError('no GUI')) as root,contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(v.main(['runtime-check']),203);self.assertFalse(json.loads(out.getvalue())['full_gui_eligible']);self.assertIn('vaultkit-error: 203',err.getvalue());self.assertFalse(root.called)
    def test_runtime_check_explicit_fallback_not_full_gui(self):
        with patch.object(v.sys,'platform','darwin'),patch.object(v,'_dialog_backend',return_value='osascript'),contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(v.main(['runtime-check']),203)
            data=json.loads(out.getvalue());self.assertFalse(data['full_gui_eligible']);self.assertEqual(data['backend_requested'],'osascript')
    def test_old_python_info_version_nonsecret_compatibility(self):
        with patch.object(v.sys,'version_info',(3,9,6)),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(v.main(['version']),0);self.assertIn('vaultkit',out.getvalue())
    def test_explicit_supported_python_short_fallback_unchanged(self):
        with patch.object(v.sys,'platform','darwin'),patch.object(v,'_dialog_backend',return_value='osascript'),patch.object(v,'_osascript_ask',return_value=None) as osa:
            self.assertIsNone(v.dialog_ask('synthetic','synthetic',hidden=True));self.assertTrue(osa.called)

if __name__=='__main__':unittest.main(verbosity=2)
