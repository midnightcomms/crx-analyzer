"""Exercise the shipped GTK setup window and real local backend under Xvfb."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
import traceback

from PIL import ImageGrab


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--deep',action='store_true')
    parser.add_argument('--uninstall',action='store_true',help='Test cancellation and real dpkg removal with the VM authorization stand-in')
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    assert os.geteuid()!=0
    assert os.listdir('/sys/class/net')==['lo']
    module_path=Path('/usr/lib/crx-local-analyzer/setup-ui/setup.py')
    spec=importlib.util.spec_from_file_location('midnight_setup',module_path)
    setup=importlib.util.module_from_spec(spec);spec.loader.exec_module(setup)
    setup.Gtk.init();setup.Gtk.Settings.get_default().set_property('gtk-enable-animations',False)
    db=Path.home()/'.local/share/crx-local-analyzer/reports.sqlite3'
    before=hashlib.sha256(db.read_bytes()).hexdigest()if db.exists()else None
    app=setup.SetupApplication();state={'step':0,'passed':False};started=time.monotonic()
    def capture(name):
        # Xvfb has no window manager: the single app surface starts at (0, 0).
        ImageGrab.grab(bbox=(0,0,app.window.get_width(),app.window.get_height())).save(args.output/(name+'.png'))
    def fail(message):
        state['error']=message;state['seconds']=round(time.monotonic()-started,3);app.quit();return False
    def tick():
        try:
            w=app.window
            current={'step':state['step'],'phase':w.phase if w else None,'busy':w.busy if w else None}
            if current!=state.get('last_progress'):
                (args.output/'progress.json').write_text(json.dumps(current)+'\n');state['last_progress']=current
            if time.monotonic()-started>240:return fail('Setup UI exceeded 240 seconds')
            if not w or w.busy:return True
            if w.phase=='error'and state['step']!=5:return fail(w.error_copy.get_text())
            if state['step']==0:
                assert w.verification and w.install_button.get_sensitive()
                assert w.verification['self_signed']and w.publisher['publisher']=='midnightcomms'
                state['report_count']=w.report_count;state['signature']=w.verification
                state['automatic_chrome_install']=w.automatic
                capture('welcome');w.publisher_dialog();state['step']=1
            elif state['step']==1:
                capture('publisher-dialog');w.last_dialog.force_close();w.install_button.emit('clicked');state['step']=2
            elif state['step']==2:
                assert w.phase=='chrome'and w.installation['reports_preserved']
                if w.automatic:assert w.installation['automatic_chrome_install']and w.installation['extension_enabled']is None
                assert w.extension_path.get_text().endswith('/extension')
                capture('chrome-setup');w.copy_extension();w.check_health(args.deep);state['step']=3
            elif state['step']==3:
                assert w.phase=='health'and w.last_health
                if args.deep:assert w.last_health['features']['offline_chrome']=='ready'
                capture('health');state['health_features']=w.last_health['features']
                w.confirm_remove();state['step']=4
            elif state['step']==4:
                capture('remove-confirmation');w.last_dialog.force_close()
                # Cancel must preserve the actual release and report bytes.
                assert Path(w.installation['host']).is_file()
                assert (hashlib.sha256(db.read_bytes()).hexdigest()if db.exists()else None)==before
                if args.uninstall:
                    assert w.automatic
                    (Path.home()/'cancel-package-removal').touch()
                    w.confirm_remove();w.last_dialog.emit('response','remove');w.last_dialog.force_close()
                    state['step']=5;return True
                state.update(passed=True,offline=True,report_database_bytes_preserved=True,
                    real_backend=True,remove_canceled=True,seconds=round(time.monotonic()-started,3))
                app.quit();return False
            elif state['step']==5:
                assert w.phase=='error'and 'cancelled'in w.error_copy.get_text()
                assert Path('/usr/lib/crx-local-analyzer/crx-local-host').exists()
                assert (hashlib.sha256(db.read_bytes()).hexdigest()if db.exists()else None)==before
                capture('uninstall-cancelled');state['authorization_cancel_preserved_package']=True
                (Path.home()/'cancel-package-removal').unlink()
                w.confirm_remove();w.last_dialog.emit('response','remove');w.last_dialog.force_close()
                state['step']=6
            elif state['step']==6:
                assert w.phase=='removed'
                assert not Path('/usr/lib/crx-local-analyzer').exists()
                assert not Path('/usr/share/google-chrome/extensions/iolpdellfmojghkcgmdfanleeoaohefa.json').exists()
                assert not Path('/etc/opt/chrome/native-messaging-hosts/org.crx_local_analyzer.packaged.json').exists()
                assert (hashlib.sha256(db.read_bytes()).hexdigest()if db.exists()else None)==before
                capture('application-removed')
                state.update(passed=True,offline=True,report_database_bytes_preserved=True,real_backend=True,
                    system_package_removed=True,authorization_scope='VM stand-in; actual helper and dpkg; desktop Polkit agent not exercised',
                    seconds=round(time.monotonic()-started,3))
                app.quit();return False
            return True
        except Exception:
            return fail(traceback.format_exc())
    setup.GLib.timeout_add(600,tick)
    app.run([sys.argv[0]])
    (args.output/'result.json').write_text(json.dumps(state,indent=2)+'\n')
    print(json.dumps(state))
    assert state['passed'],state.get('error')


if __name__=='__main__':main()
