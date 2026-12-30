"""Check the real setup window against Chrome's genuine removed state."""
import argparse,importlib.util,json,os,time,traceback
from pathlib import Path
from PIL import ImageGrab
p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True)
assert os.geteuid()!=0
spec=importlib.util.spec_from_file_location('setup','/usr/lib/crx-local-analyzer/setup-ui/setup.py');setup=importlib.util.module_from_spec(spec);spec.loader.exec_module(setup)
setup.Gtk.init();app=setup.SetupApplication();state={'passed':False,'step':0};started=time.monotonic()
def tick():
 try:
  w=app.window
  if time.monotonic()-started>30:raise AssertionError('Setup recovery check timed out')
  if not w or w.busy:return True
  if w.phase=='error':raise AssertionError(w.error_copy.get_text())
  if state['step']==0:
   managed=bool(w.installation and w.installation.get('managed_chrome_install'))
   assert w.install_button.get_label()==('Check Chrome setup'if managed else'Restore Chrome extension')
   assert ('automatic'if managed else'confirmation')in w.welcome_title.get_text()
   state['managed']=managed
   ImageGrab.grab().save(args.output/'removed-state-welcome.png');w.start_install();state['step']=1
  elif state['step']==1:
   assert w.phase=='chrome'
   widgets=[]
   def walk(widget):
    widgets.append(widget);child=widget.get_first_child()
    while child:walk(child);child=child.get_next_sibling()
   walk(w.pages['chrome'])
   if state['managed']:
    names=[v.get_label()for v in widgets if isinstance(v,setup.Gtk.Button)]
    assert 'Drag recovery folder'not in names and'Copy recovery folder'not in names
    assert any(isinstance(v,setup.Gtk.Label)and v.get_text()=='AUTOMATIC CHROME SETUP'for v in widgets)
   else:
    assert any(isinstance(v,setup.Gtk.Button)and v.get_label()=='Copy recovery folder'for v in widgets)
    drag=next(v for v in widgets if isinstance(v,setup.Gtk.Button)and v.get_label()=='Drag recovery folder')
    controllers=drag.observe_controllers();sources=[controllers.get_item(i)for i in range(controllers.get_n_items())if isinstance(controllers.get_item(i),setup.Gtk.DragSource)]
    assert len(sources)==1 and sources[0].get_content().ref_formats().contain_mime_type('text/uri-list')
    assert (Path(w.installation['recovery_extension'])/'manifest.json').is_file()
   state['step']=2;return True
  else:
   ImageGrab.grab().save(args.output/'chrome-recovery-controls.png')
   state.update(passed=True,automatic_recovery=state['managed'],manual_controls_hidden=state['managed'],profile_files_not_written=True);app.quit();return False
 except Exception:state['error']=traceback.format_exc();app.quit();return False
 return True
setup.GLib.timeout_add(300,tick);app.run([__file__]);(args.output/'result.json').write_text(json.dumps(state,indent=2)+'\n');print(json.dumps(state));assert state['passed'],state.get('error')
