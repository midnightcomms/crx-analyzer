"""Exercise actual desktop Polkit prompts in the disposable offline VM.

Only the VM test account's generated password is typed. No host credentials,
permissive Polkit rules, pkexec replacement or authentication stand-in is used.
"""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import time
import traceback
from PIL import ImageGrab

class X11:
    def __init__(self):
        self.x=C.CDLL('libX11.so.6');self.xt=C.CDLL('libXtst.so.6')
        self.x.XOpenDisplay.argtypes=[C.c_char_p];self.x.XOpenDisplay.restype=C.c_void_p
        self.d=self.x.XOpenDisplay(None);assert self.d
        self.x.XDefaultRootWindow.argtypes=[C.c_void_p];self.x.XDefaultRootWindow.restype=C.c_ulong
        self.root=self.x.XDefaultRootWindow(self.d)
        self.x.XInternAtom.argtypes=[C.c_void_p,C.c_char_p,C.c_int];self.x.XInternAtom.restype=C.c_ulong
        self.pid_atom=self.x.XInternAtom(self.d,b'_NET_WM_PID',False)
        self.x.XQueryTree.argtypes=[C.c_void_p,C.c_ulong,C.POINTER(C.c_ulong),C.POINTER(C.c_ulong),C.POINTER(C.POINTER(C.c_ulong)),C.POINTER(C.c_uint)]
        self.x.XGetWindowProperty.argtypes=[C.c_void_p,C.c_ulong,C.c_ulong,C.c_long,C.c_long,C.c_int,C.c_ulong,C.POINTER(C.c_ulong),C.POINTER(C.c_int),C.POINTER(C.c_ulong),C.POINTER(C.c_ulong),C.POINTER(C.POINTER(C.c_ubyte))]
        self.x.XFetchName.argtypes=[C.c_void_p,C.c_ulong,C.POINTER(C.c_char_p)]
        self.x.XFree.argtypes=[C.c_void_p]
        self.x.XGetWindowAttributes.argtypes=[C.c_void_p,C.c_ulong,C.c_void_p]
        self.x.XRaiseWindow.argtypes=[C.c_void_p,C.c_ulong]
        self.x.XSetInputFocus.argtypes=[C.c_void_p,C.c_ulong,C.c_int,C.c_ulong]
        self.x.XSync.argtypes=[C.c_void_p,C.c_int]
        self.x.XStringToKeysym.argtypes=[C.c_char_p];self.x.XStringToKeysym.restype=C.c_ulong
        self.x.XKeysymToKeycode.argtypes=[C.c_void_p,C.c_ulong];self.x.XKeysymToKeycode.restype=C.c_uint
        self.xt.XTestFakeKeyEvent.argtypes=[C.c_void_p,C.c_uint,C.c_int,C.c_ulong]
    def windows(self,pid):
        root=C.c_ulong();parent=C.c_ulong();children=C.POINTER(C.c_ulong)();count=C.c_uint()
        self.x.XQueryTree(self.d,self.root,C.byref(root),C.byref(parent),C.byref(children),C.byref(count))
        found=[]
        try:
            for index in range(count.value):
                win=children[index];kind=C.c_ulong();fmt=C.c_int();items=C.c_ulong();after=C.c_ulong();data=C.POINTER(C.c_ubyte)()
                self.x.XGetWindowProperty(self.d,win,self.pid_atom,0,1,False,0,C.byref(kind),C.byref(fmt),C.byref(items),C.byref(after),C.byref(data))
                try:owner=C.cast(data,C.POINTER(C.c_ulong))[0]if items.value else None
                finally:
                    if data:self.x.XFree(data)
                if owner!=pid:continue
                class Attributes(C.Structure):
                    _fields_=[('x',C.c_int),('y',C.c_int),('width',C.c_int),('height',C.c_int),('border_width',C.c_int),('depth',C.c_int),
                     ('visual',C.c_void_p),('root',C.c_ulong),('class_',C.c_int),('bit_gravity',C.c_int),('win_gravity',C.c_int),('backing_store',C.c_int),
                     ('backing_planes',C.c_ulong),('backing_pixel',C.c_ulong),('save_under',C.c_int),('colormap',C.c_ulong),('map_installed',C.c_int),('map_state',C.c_int),
                     ('all_event_masks',C.c_long),('your_event_mask',C.c_long),('do_not_propagate_mask',C.c_long),('override_redirect',C.c_int),('screen',C.c_void_p)]
                attr=Attributes();self.x.XGetWindowAttributes(self.d,win,C.byref(attr))
                if attr.map_state!=2 or attr.width<100 or attr.height<100:continue
                title=C.c_char_p();self.x.XFetchName(self.d,win,C.byref(title))
                try:name=title.value.decode(errors='replace')if title.value else''
                finally:
                    if title:self.x.XFree(title)
                found.append({'window':win,'pid':owner,'title':name,'width':attr.width,'height':attr.height})
        finally:
            if children:self.x.XFree(children)
        return found
    def focus(self,window):
        self.x.XRaiseWindow(self.d,window);self.x.XSetInputFocus(self.d,window,2,0);self.x.XSync(self.d,False)
    def key(self,name):
        key=self.x.XKeysymToKeycode(self.d,self.x.XStringToKeysym(name.encode()));assert key
        self.xt.XTestFakeKeyEvent(self.d,key,True,0);self.xt.XTestFakeKeyEvent(self.d,key,False,0);self.x.XSync(self.d,False)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--agent',required=True);p.add_argument('--output',type=Path,required=True);args=p.parse_args()
    assert os.geteuid()==19001 and os.listdir('/sys/class/net')==['lo']
    assert'NoNewPrivs:\t0'in Path('/proc/self/status').read_text()
    args.output.mkdir(parents=True,exist_ok=True)
    db=Path.home()/'.local/share/crx-local-analyzer/reports.sqlite3'
    before=hashlib.sha256(db.read_bytes()).hexdigest()
    def reports():
        with sqlite3.connect(db.as_uri()+'?mode=ro',uri=True)as connection:
            return{i:hashlib.sha256(v.encode()).hexdigest()for i,v in connection.execute('SELECT id,report_json FROM reports')}
    original=reports()
    spec=importlib.util.spec_from_file_location('real_setup','/usr/lib/crx-local-analyzer/setup-ui/setup.py')
    setup=importlib.util.module_from_spec(spec);spec.loader.exec_module(setup);setup.Gtk.init();setup.Gtk.Settings.get_default().set_property('gtk-enable-animations',False)
    agent=subprocess.Popen([args.agent],stdout=open(args.output/'agent.stdout.log','w'),stderr=open(args.output/'agent.stderr.log','w'))
    x=X11();app=setup.SetupApplication();started=time.monotonic();state={'passed':False,'step':0,'agent':args.agent,'real_polkit':True,'session_id':os.environ.get('XDG_SESSION_ID')}
    prompt_seen={}
    state['login_session']=subprocess.check_output(['loginctl','show-session',state['session_id'],'-p','Active','-p','Remote','-p','Seat','-p','Type'],text=True).strip()
    assert'Active=yes'in state['login_session']and'Seat=seat0'in state['login_session']and'Remote=no'in state['login_session'],state['login_session']
    def capture(name):ImageGrab.grab().save(args.output/(name+'.png'))
    def unchanged():assert hashlib.sha256(db.read_bytes()).hexdigest()==before and reports()==original
    def progress(stage):
        state['stage']=stage;(args.output/'progress.json').write_text(json.dumps({k:v for k,v in state.items()if k!='error'})+'\n')
    def tick():
        try:
            if time.monotonic()-started>180:raise AssertionError('Real Polkit test exceeded 180 seconds')
            assert agent.poll()is None,'Authentication agent exited; see agent.stderr.log'
            w=app.window
            if not w:return True
            if w.busy and state['step']not in (3,5):return True
            if w.phase=='error'and state['step']not in (3,4,5):raise AssertionError(w.error_copy.get_text())
            if state['step']==0:
                if not w.verification:return True
                assert w.automatic;progress('package_verified');w.start_install();state['step']=1
            elif state['step']==1:
                assert w.phase=='chrome';w.check_health(False);state['step']=2
            elif state['step']==2:
                assert w.phase=='health';unchanged();w.confirm_remove();capture('app-uninstall-confirmation')
                w.last_dialog.emit('response','remove');w.last_dialog.force_close();state['step']=3;progress('waiting_for_cancel_prompt')
            elif state['step']==3:
                windows=x.windows(agent.pid)
                if not windows:
                    if not w.busy:raise AssertionError('No Polkit prompt: '+w.error_copy.get_text())
                    return True
                if time.monotonic()-prompt_seen.setdefault('cancel',time.monotonic())<1:return True
                state['cancel_prompt']=windows[0];capture('polkit-cancel-prompt');x.focus(windows[0]['window']);x.key('Escape');state['step']=4;progress('cancel_sent')
            elif state['step']==4:
                if w.busy:return True
                assert w.phase=='error'and'cancelled'in w.error_copy.get_text(),w.error_copy.get_text()
                assert Path('/usr/lib/crx-local-analyzer/crx-local-host').exists()
                assert Path('/usr/share/google-chrome/extensions/iolpdellfmojghkcgmdfanleeoaohefa.json').exists()
                unchanged();capture('polkit-cancel-kept-package');state['cancel_passed']=True
                w.confirm_remove();w.last_dialog.emit('response','remove');w.last_dialog.force_close();state['step']=5;progress('waiting_for_approval_prompt')
            elif state['step']==5:
                windows=x.windows(agent.pid)
                if not windows:
                    if not w.busy:raise AssertionError('No second Polkit prompt: '+w.error_copy.get_text())
                    return True
                if time.monotonic()-prompt_seen.setdefault('approve',time.monotonic())<1:return True
                state['approval_prompt']=windows[0];capture('polkit-authenticate-prompt');x.focus(windows[0]['window'])
                password=(Path.home()/'polkit-test-password').read_text().strip()
                assert password and all(char in'0123456789abcdef'for char in password)
                for char in password:x.key(char)
                x.key('Return');state['step']=6;progress('test_account_password_submitted')
            elif state['step']==6:
                if w.busy:return True
                assert w.phase=='removed',w.error_copy.get_text()
                assert not Path('/usr/lib/crx-local-analyzer').exists()
                assert not Path('/usr/share/google-chrome/extensions/iolpdellfmojghkcgmdfanleeoaohefa.json').exists()
                assert not Path('/etc/opt/chrome/native-messaging-hosts/org.crx_local_analyzer.packaged.json').exists()
                unchanged();capture('polkit-authorized-uninstall-complete')
                state.update(passed=True,uninstall_passed=True,report_count=len(original),report_database_bytes_preserved=True,
                    all_report_payloads_preserved=True,normal_polkit_and_pam=True,authorization_stand_in=False,seconds=round(time.monotonic()-started,3))
                progress('complete');app.quit();return False
            return True
        except Exception:
            capture('failure');state['error']=traceback.format_exc()
            # A rejected extra argument makes this diagnostic incapable of
            # removing the package even if authorization were cached.
            diagnostic=subprocess.Popen(['/usr/bin/pkexec','--disable-internal-agent',
                '/usr/lib/crx-local-analyzer/setup-ui/remove-package.py','diagnostic-invalid-argument'],
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:stdout,stderr=diagnostic.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                diagnostic.terminate();stdout,stderr=diagnostic.communicate(timeout=3)
            (args.output/'pkexec-diagnostic.stderr.log').write_bytes(stderr)
            state['pkexec_diagnostic_exit']=diagnostic.returncode
            app.quit();return False
    setup.GLib.timeout_add(400,tick)
    try:app.run([__file__])
    finally:
        agent.terminate()
        try:agent.wait(timeout=5)
        except subprocess.TimeoutExpired:agent.kill();agent.wait()
        state['seconds']=round(time.monotonic()-started,3)
        (args.output/'result.json').write_text(json.dumps(state,indent=2)+'\n')
    print(json.dumps(state));assert state['passed'],state.get('error')
if __name__=='__main__':main()
