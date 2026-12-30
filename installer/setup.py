#!/usr/bin/python3
"""Native, per-user setup. All backend commands are fixed and remain local."""
import ctypes
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading

import gi
gi.require_version('Gtk', '4.0')
gi.require_version('Adw', '1')
from gi.repository import Adw, Gdk, Gio, GLib, Gtk, Pango

ASSETS = Path(__file__).resolve().parent
PAYLOAD = ASSETS.parent
COMMANDS = {
    'verify': ('verify-package',), 'install': ('install',), 'inspect': ('inspect',),
    'quick': ('doctor', '--json'), 'deep': ('doctor', '--deep', '--json'),
    'remove': ('uninstall', '--keep-reports'),
    'package-status': ('package-status',),
    'quick-packaged': ('doctor', '--packaged', '--json'),
    'deep-packaged': ('doctor', '--packaged', '--deep', '--json'),
    'remove-package': ('remove-package',),
}


def recovery_folder_drag(path):
    control=button('Drag recovery folder',lambda:None,'key-button')
    control.set_tooltip_text('Drag this folder onto Chrome’s extensions page with Developer mode enabled.')
    source=Gtk.DragSource();source.set_actions(Gdk.DragAction.COPY)
    file=Gio.File.new_for_path(path)
    source.set_content(Gdk.ContentProvider.new_union([
        Gdk.ContentProvider.new_for_value(Gdk.FileList.new_from_list([file])),
        Gdk.ContentProvider.new_for_bytes('text/uri-list',GLib.Bytes.new((file.get_uri()+'\r\n').encode()))]))
    control.add_controller(source)
    return control


def backend(operation):
    if operation not in COMMANDS:
        raise ValueError('Unsupported setup operation')
    process = subprocess.run([str(PAYLOAD/'crx-setup'), *COMMANDS[operation]],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=220 if operation in ('deep','deep-packaged','remove-package') else 40, start_new_session=True)
    if len(process.stdout) > 1024*1024 or len(process.stderr) > 16*1024:
        raise RuntimeError('The local setup response exceeded its limit.')
    if process.returncode:
        raise RuntimeError(process.stderr.decode(errors='replace').strip()[-1500:] or 'The local setup command failed.')
    return json.loads(process.stdout)


def label(text, css='', wrap=True):
    widget=Gtk.Label(label=text, xalign=0)
    widget.set_use_markup(False)
    widget.set_wrap(wrap)
    widget.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
    if css:widget.add_css_class(css)
    return widget


def button(text, callback, css=''):
    widget=Gtk.Button(label=text)
    if css:widget.add_css_class(css)
    widget.connect('clicked',lambda _b:callback())
    return widget


def saved_report_count():
    path=Path.home()/'.local/share/crx-local-analyzer/reports.sqlite3'
    if not path.is_file():return 0
    try:
        with sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=0.25)as connection:
            return connection.execute('SELECT count(*) FROM reports').fetchone()[0]
    except sqlite3.Error:
        return None


def register_fonts():
    try:
        library=ctypes.CDLL('libfontconfig.so.1')
        library.FcConfigGetCurrent.restype=ctypes.c_void_p
        library.FcConfigAppFontAddFile.argtypes=[ctypes.c_void_p,ctypes.c_char_p]
        for name in ['Ubuntu-Variable.ttf','UbuntuMono-Variable.ttf']:
            library.FcConfigAppFontAddFile(library.FcConfigGetCurrent(),os.fsencode(PAYLOAD/'extension/vendor/ubuntu'/name))
    except OSError:
        pass


class SetupWindow(Adw.ApplicationWindow):
    def __init__(self,application,preview=False):
        super().__init__(application=application,title='midnightcomms · CRX Local Analyzer')
        self.set_default_size(980,720)
        self.set_size_request(800,620)
        self.add_css_class('midnight-setup')
        self.preview=preview;self.busy=False;self.phase='welcome';self.installation=None;self.automatic=False
        self.verification=None;self.last_health=None;self.last_dialog=None;self.steps=[]
        self.publisher=json.loads((ASSETS/'publisher.json').read_text())
        self.report_count=saved_report_count()
        self.connect('close-request',self.close_requested)
        provider=Gtk.CssProvider();provider.load_from_path(str(ASSETS/'style.css'))
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(),provider,Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        Adw.StyleManager.get_default().set_color_scheme(Adw.ColorScheme.FORCE_DARK)
        self.overlay=Adw.ToastOverlay();self.set_content(self.overlay)
        toolbar=Adw.ToolbarView();self.overlay.set_child(toolbar)
        header=Adw.HeaderBar();header.add_css_class('flat')
        header.set_title_widget(Adw.WindowTitle(title='CRX Local Analyzer',subtitle='Setup by midnightcomms'))
        info=Gtk.Button(icon_name='dialog-information-symbolic',tooltip_text='Publisher and signing key')
        info.connect('clicked',lambda _b:self.publisher_dialog());header.pack_end(info)
        toolbar.add_top_bar(header)
        root=Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL);toolbar.set_content(root)
        sidebar=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=12);sidebar.add_css_class('setup-sidebar');sidebar.set_size_request(216,-1);root.append(sidebar)
        sidebar.append(label('m.', 'brand-mark'));sidebar.append(label('midnightcomms','publisher-name'))
        sidebar.append(label('LOCAL ANALYZER','sidebar-caption'))
        for index,title in enumerate(['Welcome','Local runtime','Chrome extension','Check setup']):
            row=Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL,spacing=12);row.add_css_class('setup-step')
            row.append(label(f'{index+1:02d}','step-number'));row.append(label(title,'step-title'));sidebar.append(row);self.steps.append(row)
        spacer=Gtk.Box();spacer.set_vexpand(True);sidebar.append(spacer)
        sidebar.append(label('Your reports stay\non this device.','sidebar-footer'))
        outer=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=20);outer.add_css_class('setup-content');outer.set_hexpand(True);root.append(outer)
        self.stack=Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE,transition_duration=160);self.stack.set_vexpand(True)
        self.stack.set_vhomogeneous(False)
        scroll=Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        scroll.set_vexpand(True);scroll.set_child(self.stack);outer.append(scroll)
        self.pages={name:Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=18)for name in ['welcome','working','chrome','health','error','removed']}
        for name,page in self.pages.items():self.stack.add_named(page,name)
        self.make_welcome();self.make_working();self.make_chrome();self.make_health();self.make_error();self.make_removed()
        self.footer=Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL,spacing=10)
        self.footer.append(label('midnightcomms  /  Linux','footer-label',wrap=False))
        spacer=Gtk.Box();spacer.set_hexpand(True);self.footer.append(spacer)
        self.footer.append(self.install_button)
        self.footer.append(button('Close',self.close,'quiet-button'));outer.append(self.footer)
        self.show_phase('welcome',0)
        if not preview:
            self.run_job('verify',self.verified,show_working=False)

    def make_welcome(self):
        p=self.pages['welcome'];self.welcome_eyebrow=label('SETUP FOR THIS ACCOUNT','eyebrow');p.append(self.welcome_eyebrow)
        self.welcome_title=label('Set up your\nlocal analyzer.','hero-title');p.append(self.welcome_title)
        self.welcome_copy=label('Review extension code and browser behavior. Keep the results here.','body-copy');p.append(self.welcome_copy)
        self.signature_status=label('Design preview'if self.preview else'Checking the package signature…','signature-status')
        box=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=8);box.add_css_class('trust-card');box.append(self.signature_status)
        box.append(label('Self-signed publisher key · midnightcomms','muted-copy'))
        box.append(button('View signing key',self.publisher_dialog,'key-button'));p.append(box)
        cards=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=6);cards.add_css_class('feature-card')
        for title,copy in [('Local runtime','Installs a matching analyzer, worker and extension.'),('Offline checks','Code analysis and browser tests have no external connection.'),('Saved reports',f'{self.report_count} reports found. Setup keeps them.'if self.report_count is not None else'Your existing report library stays in this account.')]:
            row=Adw.ActionRow(title=title,subtitle=copy);row.set_use_markup(False);cards.append(row)
        p.append(cards)
        self.install_button=button('Set up this account',self.start_install,'suggested-action');self.install_button.set_sensitive(False)
        p.append(label('No administrator password is needed for this step.','small-copy'))

    def make_working(self):
        p=self.pages['working'];p.append(label('LOCAL SETUP','eyebrow'))
        self.work_title=label('Preparing your analyzer…','hero-title');p.append(self.work_title)
        self.work_copy=label('Keep this window open while the local command finishes.','body-copy');p.append(self.work_copy)
        self.spinner=Gtk.Spinner();self.spinner.set_size_request(44,44);self.spinner.set_halign(Gtk.Align.START);p.append(self.spinner)
        self.progress=Gtk.ProgressBar();p.append(self.progress)
        p.append(label('Saved reports are kept in place.','muted-copy'))

    def make_chrome(self):
        p=self.pages['chrome'];p.append(label('LOCAL RUNTIME INSTALLED','eyebrow'));p.append(label('Connect it\nto Chrome.','hero-title'))
        p.append(label('Open Chrome’s extension page, enable Developer mode and choose Load unpacked.','body-copy'))
        self.extension_path=label('','path-copy');self.extension_path.set_selectable(True);p.append(self.extension_path)
        row=Gtk.Box(spacing=10);row.append(button('Copy folder path',self.copy_extension,'key-button'));row.append(button('Open Chrome extensions',self.open_chrome,'suggested-action'));p.append(row)
        p.append(label('Select the folder above. Then open the extension’s Options → System health.','muted-copy'))
        p.append(button('Run offline setup checks',lambda:self.check_health(True),'suggested-action'))
        p.append(button('Check host only',lambda:self.check_health(False),'quiet-button'))
        p.append(label('Chrome still needs your confirmation to load the extension.','small-copy'))

    def make_health(self):
        p=self.pages['health'];p.append(label('SETUP RESULTS','eyebrow'))
        self.health_title=label('Local checks complete.','hero-title');p.append(self.health_title)
        self.health_copy=label('','body-copy');p.append(self.health_copy)
        self.health_rows=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=6);self.health_rows.add_css_class('feature-card');p.append(self.health_rows)
        self.check_details=button('View check details',self.health_dialog,'key-button');p.append(self.check_details)
        row=Gtk.Box(spacing=10);row.append(button('Chrome setup',lambda:self.show_phase('chrome',2),'suggested-action'));row.append(button('Check again',lambda:self.check_health(True),'quiet-button'));p.append(row)
        self.remove_button=button('Remove this account’s runtime…',self.confirm_remove,'quiet-button');p.append(self.remove_button)

    def make_error(self):
        p=self.pages['error'];p.append(label('SETUP NEEDS ATTENTION','eyebrow'));p.append(label('This step\ncouldn’t finish.','hero-title'))
        self.error_copy=label('','body-copy');self.error_copy.set_selectable(True);p.append(self.error_copy)
        p.append(label('Your saved report data has not been removed.','muted-copy'))
        p.append(button('Back to setup',self.retry,'suggested-action'))

    def make_removed(self):
        p=self.pages['removed'];p.append(label('ACCOUNT RUNTIME REMOVED','eyebrow'));p.append(label('Your reports\nare still here.','hero-title'))
        p.append(label('The local runtime and Chrome registration were removed. The system package and saved reports remain.','body-copy'))
        p.append(button('Set up again',self.start_install,'suggested-action'))

    def show_phase(self,name,step):
        self.phase=name;self.stack.set_visible_child_name(name)
        self.install_button.set_visible(name=='welcome')
        for index,row in enumerate(self.steps):
            row.remove_css_class('current-step');row.remove_css_class('finished-step')
            if index==step:row.add_css_class('current-step')
            elif index<step:row.add_css_class('finished-step')

    def run_job(self,operation,completed,show_working=True):
        if self.busy or self.preview:return
        self.busy=True;self.install_button.set_sensitive(False)
        if show_working:
            self.work_title.set_text({'install':'Installing your\nlocal runtime…','quick':'Checking the\nlocal host…','deep':'Checking your\noffline sandbox…','remove':'Removing the\naccount runtime…','remove-package':'Authorizing package\nremoval…'}.get(operation,'Checking setup…'))
            self.show_phase('working',1 if operation=='install'else 3);self.spinner.start()
        pulse=GLib.timeout_add(120,lambda:(self.progress.pulse()or True)if self.busy else False)
        def work():
            try:result=backend(operation);error=None
            except Exception as e:result=None;error=str(e)
            GLib.idle_add(self.finish_job,result,error,completed)
        threading.Thread(target=work,daemon=True).start()

    def finish_job(self,result,error,completed):
        self.busy=False;self.spinner.stop()
        self.install_button.set_sensitive(self.verification is not None)
        if error:self.error_copy.set_text(error);self.show_phase('error',1)
        else:completed(result)
        return False

    def verified(self,result):
        if not result.get('signature_verified')or result.get('publisher')!='midnightcomms' or result.get('fingerprint')!=self.publisher['fingerprint']:
            self.error_copy.set_text('The package does not match the expected midnightcomms signing key.');self.show_phase('error',0);return
        self.verification=result;register_fonts();self.signature_status.set_text('Package signature verified · midnightcomms')
        self.automatic=bool(result.get('packaged_extension_id'))
        if self.automatic:
            self.welcome_eyebrow.set_text('INSTALLED BY THE DEBIAN PACKAGE')
            self.welcome_title.set_text('Your analyzer\nis installed.')
            self.welcome_copy.set_text('Check Chrome setup to see whether the extension is registered, recorded in Chrome, or needs your confirmation. Your reports stay here.')
            self.install_button.set_label('Check Chrome installation')
            self.remove_button.set_label('Uninstall…')
        self.install_button.set_sensitive(True)
        if self.automatic:self.run_job('package-status',self.checked_chrome,show_working=False)

    def checked_chrome(self,result):
        self.installation=result
        if result.get('managed_chrome_install'):
            self.welcome_title.set_text('Chrome setup\nis automatic.')
            self.welcome_copy.set_text('The Linux package installs and restores its Chrome extension from local files. Exit Chrome completely and reopen it to apply setup. Your saved reports stay in the existing library.')
            self.install_button.set_label('Check Chrome setup')
            self.install_button.set_sensitive(True)
            return
        removed=[p['profile_directory']for p in result.get('chrome_profiles',[])if p.get('status')=='removed_in_chrome']
        if removed:
            self.welcome_title.set_text('Chrome needs\nyour confirmation.')
            self.welcome_copy.set_text('Chrome remembers this extension being removed in '+', '.join(removed)+'. Reinstalling the Linux package or restarting Chrome does not clear that choice. Use Chrome setup to restore the signed extension.')
            self.install_button.set_label('Restore Chrome extension')
        self.install_button.set_sensitive(True)

    def start_install(self):
        if self.verification is None:return
        self.run_job('package-status'if self.automatic else'install',self.installed)

    def installed(self,result):
        if not result.get('installed'):raise RuntimeError('The local runtime was not installed.')
        self.installation=result;self.extension_path.set_text(str(Path(result['release'])/'extension'));self.show_phase('chrome',2)
        if result.get('automatic_chrome_install'):
            page=self.pages['chrome']
            while page.get_first_child():page.remove(page.get_first_child())
            if result.get('managed_chrome_install'):
                page.append(label('AUTOMATIC CHROME SETUP','eyebrow'))
                page.append(label('Open Chrome\nto finish setup.','hero-title'))
                page.append(label('Exit Chrome completely, then open it again. The Linux package installs or restores this extension automatically from its local archive. Developer mode and folder loading are not needed.','body-copy'))
                page.append(label('The package manages only CRX Local Analyzer. Chrome may say “Managed by your organization”. Use Uninstall in this app or your package manager to remove it; your reports are kept.','body-copy'))
                page.append(button('Open Chrome extensions',self.open_chrome,'suggested-action'))
                page.append(label('Open the extension’s Options → System health to confirm its actual connection and report access. Registered files alone do not verify a browser connection.','small-copy'))
                page.append(button('Run offline setup checks',lambda:self.check_health(True),'suggested-action'))
                page.append(button('Check host only',lambda:self.check_health(False),'quiet-button'))
                page.append(button('Refresh Chrome status',self.start_install,'quiet-button'))
                return
            removed=[p['profile_directory']for p in result.get('chrome_profiles',[])if p.get('status')=='removed_in_chrome']
            page.append(label('CHROME CONFIRMATION NEEDED'if removed else'CHROME INSTALLATION REGISTERED','eyebrow'))
            page.append(label('Restore your\nChrome extension.'if removed else'Finish setup\nin Chrome.','hero-title'))
            page.append(label('Chrome records this extension as removed in '+', '.join(removed)+'. Open Chrome’s extensions page, enable Developer mode, and drag the recovery folder button below onto that page. You can also use Load unpacked and select the same folder. It uses the same packaged extension ID.'if removed else'The signed extension is registered for Chrome’s next full start. Exit Chrome completely and open it again. Registration alone does not confirm that the extension is installed or enabled.','body-copy'))
            page.append(label('Extension ID: '+result['extension_id'],'path-copy'))
            page.append(button('Open Chrome extensions',self.open_chrome,'suggested-action'))
            if removed:
                page.append(recovery_folder_drag(result['recovery_extension']))
                path=label(result['recovery_extension'],'path-copy');path.set_selectable(True);page.append(path)
                page.append(button('Copy recovery folder',lambda:self.copy(result['recovery_extension']),'key-button'))
                page.append(label('Open this temporary copy and choose Finish Chrome recovery. It checks the local analyzer and reports, then removes only that temporary copy. Exit Chrome completely and reopen it to load the package-managed extension. You can then turn Developer mode off.','body-copy'))
                page.append(label('Chrome performs each installation and removal itself. Setup does not edit Chrome preference files. Saved reports stay in the existing local library.','small-copy'))
            page.append(label('If Chrome is already running, opening another tab does not restart it. Use Exit in Chrome, then reopen it.','muted-copy'))
            page.append(button('Run offline setup checks',lambda:self.check_health(True),'suggested-action'))
            page.append(button('Check host only',lambda:self.check_health(False),'quiet-button'))
            page.append(label('Reports are shared with your existing installation. Removing the package keeps them.','small-copy'))
            page.append(label('If the prototype is still enabled, open the installed CRX Local Analyzer extension and choose Finish update. This checks the new copy before turning off the prototype.','small-copy'))
            page.append(button('Refresh Chrome status',self.start_install,'quiet-button'))

    def check_health(self,deep):
        self.run_job(('deep-packaged'if deep else'quick-packaged')if self.automatic else('deep'if deep else'quick'),self.health_complete)

    def health_complete(self,result):
        self.last_health=result
        features=result.get('features',{});offline=any(c.get('id')=='chrome_fixture'and c.get('status')=='pass'for c in result.get('checks',[]))
        self.health_title.set_text('The local host\nis ready.'if features.get('static_analysis')=='ready'else'Check the\nsetup results.')
        self.health_copy.set_text('Offline Chrome checks passed. Open System health in the extension to verify its connection.'if offline else'Open the results below for readiness and missing dependencies. Use Run offline setup checks to exercise Chrome. Your reports stay in place.')
        while self.health_rows.get_first_child():self.health_rows.remove(self.health_rows.get_first_child())
        names={'report_library':'Saved report library','static_analysis':'Code analysis','offline_chrome':'Offline Chrome','source_viewer':'Archive viewer','image_metadata':'Image metadata'}
        for key,title in names.items():
            value=features.get(key,'not_run');row=Adw.ActionRow(title=title,subtitle=value.replace('_',' '));row.set_use_markup(False)
            row.add_suffix(Gtk.Image(icon_name='emblem-ok-symbolic'if value=='ready'else'dialog-information-symbolic'));self.health_rows.append(row)
        self.show_phase('health',3)

    def alert(self,title,body,responses=None,callback=None):
        dialog=Adw.AlertDialog(heading=title,body=body);dialog.set_body_use_markup(False)
        for key,text in (responses or [('close','Close')]):dialog.add_response(key,text)
        dialog.set_close_response('close');dialog.set_default_response('close')
        if callback:dialog.connect('response',callback)
        self.last_dialog=dialog;dialog.present(self);return dialog

    def publisher_dialog(self):
        fingerprint=self.publisher['fingerprint'];grouped=' '.join(fingerprint[i:i+4]for i in range(0,len(fingerprint),4))
        dialog=self.alert('midnightcomms signing key',f'Self-signed OpenPGP key\n\n{grouped}\n\nA valid signature identifies this key. The publisher name is self-asserted; no outside authority has certified it.',[('copy','Copy fingerprint'),('close','Close')],lambda _d,response:self.copy(fingerprint)if response=='copy'else None)
        dialog.set_response_appearance('copy',Adw.ResponseAppearance.SUGGESTED)

    def health_dialog(self):
        checks=(self.last_health or{}).get('checks',[])
        self.alert('Local setup checks','\n\n'.join(f"{c['id'].replace('_',' ')} · {c['status'].replace('_',' ')}\n{c['message']}"for c in checks))

    def confirm_remove(self):
        if self.automatic:
            dialog=self.alert('Remove CRX Local Analyzer?',
                'This removes the Linux package and its Chrome installation registration. Saved reports, catalogs and private backups stay on this device. The system will ask you to authorize removal. Exit and reopen Chrome afterward. The separate prototype is kept.',
                [('remove','Remove application'),('close','Keep application')],
                lambda _d,response:self.run_job('remove-package',self.package_removed)if response=='remove'else None)
            dialog.set_response_appearance('remove',Adw.ResponseAppearance.DESTRUCTIVE);return
        dialog=self.alert('Remove the account runtime?','This removes the runtime and Chrome registration for this account. Saved reports, batch history and catalog data stay here.',[('remove','Remove runtime'),('close','Keep analyzer')],lambda _d,response:self.run_job('remove',lambda _r:self.show_phase('removed',1))if response=='remove'else None)
        dialog.set_response_appearance('remove',Adw.ResponseAppearance.DESTRUCTIVE)

    def package_removed(self,result):
        if not result.get('removed') or not result.get('reports_preserved'):
            raise RuntimeError('The system did not confirm package removal.')
        page=self.pages['removed']
        while page.get_first_child():page.remove(page.get_first_child())
        page.append(label('APPLICATION REMOVED','eyebrow'))
        page.append(label('Your reports\nare still here.','hero-title'))
        page.append(label('The Linux package and Chrome registration were removed. Exit Chrome completely, then reopen it to remove the extension from this profile.','body-copy'))
        page.append(label(str(result['report_library']),'path-copy'))
        page.append(label('Saved reports, catalogs, private backups and the separate prototype were kept.','small-copy'))
        page.append(button('Close',self.close,'quiet-button'))
        self.show_phase('removed',3)

    def copy(self,text):
        Gdk.Display.get_default().get_clipboard().set(text)
        self.overlay.add_toast(Adw.Toast(title='Copied'))

    def copy_extension(self):
        if self.installation and not self.automatic:self.copy(str(Path(self.installation['release'])/'extension'))

    def open_chrome(self):
        try:subprocess.Popen(['/opt/google/chrome/google-chrome','--new-tab','chrome://extensions/'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        except OSError:self.alert('Chrome is not available','Install Google Chrome Stable, then return to this setup window.')

    def retry(self):
        self.show_phase('welcome',0)
        if self.verification is None:self.run_job('verify',self.verified,show_working=False)

    def close_requested(self,_window):
        if self.busy:
            self.overlay.add_toast(Adw.Toast(title='The local setup command is still running.'));return True
        return False


class SetupApplication(Adw.Application):
    def __init__(self,preview=False):
        super().__init__(application_id='org.midnightcomms.CrxLocalAnalyzer.Setup',flags=Gio.ApplicationFlags.NON_UNIQUE)
        self.preview=preview;self.window=None
    def do_activate(self):
        if self.window is None:self.window=SetupWindow(self,self.preview)
        self.window.present()


def main():
    if os.geteuid()==0:
        print('Run setup as your desktop user, without sudo.',file=sys.stderr);return 2
    args=sys.argv[1:]
    if args not in ([],['--preview']):
        print('Usage: crx-local-analyzer [--preview]',file=sys.stderr);return 2
    return SetupApplication(preview=bool(args)).run([sys.argv[0]])


if __name__=='__main__':raise SystemExit(main())
