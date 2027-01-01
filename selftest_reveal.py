#!/usr/bin/env python3
"""Synthetic human-only reveal tests. No user credentials, actual clipboard or mapped windows."""
import contextlib,io,json,os,tempfile,pathlib
from unittest.mock import patch
import vaultkit as v
n=0
def ck(ok):
    global n
    assert ok,n
    n+=1
SECRET='synthetic-password-42';MASTER='fixture-master-key'
def run(path,args=(),side=None):
    with patch.dict(os.environ,{},clear=False):
        for k in ('SSH_CONNECTION','SSH_CLIENT','SSH_TTY','VAULTKIT_DIALOG_BACKEND'):os.environ.pop(k,None)
        with contextlib.redirect_stdout(io.StringIO()) as stdout,contextlib.redirect_stderr(io.StringIO()) as stderr,patch.object(v,'_tk_dialog',side_effect=side) as dialog,patch.object(v,'_osascript_ask',side_effect=AssertionError('fallback forbidden')) as fallback:
            try:rc=v.main(['reveal',str(path),*args])
            except SystemExit as exc:rc=exc.code
        ck(SECRET not in stdout.getvalue()+stderr.getvalue() and MASTER not in stdout.getvalue()+stderr.getvalue() and not fallback.called)
        return rc,dialog.call_args_list,stdout.getvalue(),stderr.getvalue()
with tempfile.TemporaryDirectory() as td:
    p=pathlib.Path(td)/'synthetic.vk';p.write_text(v.encrypt_bytes('CRED-FIXTURE-VIEW',MASTER,json.dumps({'secret':SECRET,'username':'fixture'}).encode()),encoding='utf8');before=p.read_bytes()
    rc,calls,out,err=run(p,('--language','zh-CN'),[MASTER,True]);ck(rc==0 and out==err=='' and len(calls)==2 and p.read_bytes()==before)
    ck(calls[0].kwargs['hidden'] and calls[0].kwargs['allow_copy'] is False and '仅本人' in calls[0].args[1])
    ck(calls[1].kwargs['view_value']==SECRET and calls[1].kwargs['timeout']==0 and calls[1].kwargs['view_remask_seconds']==120 and calls[1].kwargs['ok_label']=='Close')
    ck('剪贴板' in calls[1].args[1] and '由你决定何时关闭' in calls[1].args[1] and SECRET not in calls[1].args[1])
    rc,calls,*_=run(p,('--remask-seconds','0'),[MASTER,True]);ck(rc==0 and calls[1].kwargs['view_remask_seconds']==0 and calls[1].kwargs['timeout']==0)
    rc,calls,out,err=run(p,(),[None]);ck(rc==201 and len(calls)==1 and out=='' and 'vaultkit-error: 201' in err)
    rc,calls,out,err=run(p,(),[MASTER,None]);ck(rc==201 and len(calls)==2 and out=='')
    rc,calls,out,err=run(p,(),['wrong']*3);ck(rc==200 and len(calls)==3 and out=='')
    rc,calls,out,err=run(p,(),[v.DialogTimeout(30)]);ck(rc==202 and len(calls)==1 and out=='')
    rc,calls,out,err=run(p,(),[MASTER,RuntimeError(SECRET)]);ck(rc==203 and len(calls)==2 and out=='' and 'safe local private view unavailable' in err)
    rc,calls,out,err=run(p,(),[v._TkUnavailable('synthetic unsafe GUI')]);ck(rc==203 and len(calls)==1 and out=='')
    for args in (('--timeout','0'),('--remask-seconds','5'),('--pass-fd','3'),('--pass-file','/synthetic')):
        rc,calls,out,err=run(p,args,[]);ck(rc==203 and len(calls)==0 and out=='')
    for value in ('', 'line\nother','a\u202eb', 'x'*4097):
        bad=pathlib.Path(td)/'bad.vk';bad.write_text(v.encrypt_bytes('CRED-FIXTURE-BAD',MASTER,json.dumps({'secret':value}).encode()),encoding='utf8')
        rc,calls,out,err=run(bad,(),[MASTER]);ck(rc==203 and len(calls)==1 and out=='')
    with patch.dict(os.environ,{'VAULTKIT_DIALOG_BACKEND':'osascript'}),patch.object(v,'_tk_dialog',side_effect=AssertionError('no dialog')) as d,contextlib.redirect_stderr(io.StringIO()):ck(v.main(['view',str(p)])==203 and not d.called)
    with patch.dict(os.environ,{'SSH_CONNECTION':'synthetic ssh'}),patch.object(v,'_tk_dialog',side_effect=AssertionError('no dialog')) as d,contextlib.redirect_stderr(io.StringIO()):ck(v.main(['view',str(p)])==203 and not d.called)
    with patch.object(v,'_tk_dialog',side_effect=AssertionError('no dialog')) as d,contextlib.redirect_stderr(io.StringIO()):ck(v.main(['reveal','-'])==203 and not d.called)
    ck(p.read_bytes()==before and len(list(pathlib.Path(td).iterdir()))==2)

# Real Tk widgets, withdrawn; no OS clipboard methods called. Invoke only
# synthetic captured callbacks, not screen automation or real credential UI.
import tkinter as tk
original=tk.Tk;original_canvas=tk.Canvas.bind;original_entry=tk.Entry.bind
handlers={};clipboard=[];timers={};closed=[];sequence=[0]
def canvas_bind(self,seq=None,func=None,add=None):
    if seq=='<Button-1>' and func:handlers['eye']=func
    return original_canvas(self,seq,func,add)
def entry_bind(self,seq=None,func=None,add=None):
    if seq and func:handlers[seq]=func
    return original_entry(self,seq,func,add)
def widgets(w):
    for c in w.winfo_children():yield c;yield from widgets(c)
class Hidden(original):
    def __init__(self,*a,**kw):super().__init__(*a,**kw);self.withdraw();self.dead=False
    def attributes(self,*a,**kw):return None
    def deiconify(self,*a,**kw):return None
    def lift(self,*a,**kw):return None
    def focus_force(self,*a,**kw):return None
    def grab_set(self,*a,**kw):return None
    def clipboard_clear(self,*a,**kw):clipboard.append(('clear',None))
    def clipboard_append(self,value,*a,**kw):clipboard.append(('append',value))
    def after(self,ms,func=None,*args):
        if func and ms>=1000:
            sequence[0]+=1;ident='synthetic-timer-'+str(sequence[0]);timers[ident]=(ms,func);return ident
        return super().after(ms,func,*args)
    def after_cancel(self,ident):
        if ident.startswith('synthetic-timer-'):timers.pop(ident,None);return
        return super().after_cancel(ident)
    def destroy(self):
        if not self.dead:
            self.dead=True
            ents=[w for w in widgets(self) if isinstance(w,tk.Entry)]
            if ents:closed.append(ents[0].get())
            return super().destroy()
    def wait_window(self,window=None):
        ck(self.state()=='withdrawn')
        ent=next(w for w in widgets(self) if isinstance(w,tk.Entry));buttons=[w for w in widgets(self) if isinstance(w,tk.Button)]
        ck(ent.cget('show')=='•' and ent.get()==SECRET and ent.cget('state')=='readonly' and not bool(int(ent.cget('exportselection'))))
        ck(not clipboard and not timers and not [w for w in widgets(self) if isinstance(w,tk.Menu)])
        ck(all(handlers[k]()== 'break' for k in ('<<Copy>>','<<Cut>>','<<Paste>>','<Control-Insert>','<Command-c>','<<PasteSelection>>')) and not clipboard)
        handlers['eye']();ck(ent.cget('show')=='' and not clipboard and len(timers)==1 and next(iter(timers.values()))[0]==120000)
        idle=next(iter(timers.values()))[1];idle();ck(ent.cget('show')=='•' and not self.dead and not timers)
        handlers['eye']();ck(ent.cget('show')=='' and not self.dead);handlers['<FocusOut>']();ck(ent.cget('show')=='•' and not clipboard and not self.dead)
        next(b for b in buttons if b.cget('text')=='Copy password').invoke();ck(clipboard==[('clear',None),('append',SECRET)] and not self.dead)
        next(b for b in buttons if b.cget('text')=='Close').invoke();ck(self.dead)
with patch.object(tk,'Tk',Hidden),patch.object(tk.Canvas,'bind',canvas_bind),patch.object(tk.Entry,'bind',entry_bind):
    ck(v._tk_dialog('synthetic private view','synthetic warning: clipboard can retain',hidden=True,ok_label='Close',timeout=0,allow_copy=False,view_value=SECRET) is True)
ck(closed==[''] and clipboard==[('clear',None),('append',SECRET)])
# Disabled timed masking still allows explicit masking and close, no timer.
class NoTimer(Hidden):
    def wait_window(self,window=None):
        ent=next(w for w in widgets(self) if isinstance(w,tk.Entry));handlers['eye']();ck(ent.cget('show')=='' and not timers);handlers['eye']();ck(ent.cget('show')=='•' and not self.dead)
        next(w for w in widgets(self) if isinstance(w,tk.Button) and w.cget('text')=='Close').invoke()
clipboard.clear();timers.clear();closed.clear()
with patch.object(tk,'Tk',NoTimer),patch.object(tk.Canvas,'bind',canvas_bind),patch.object(tk.Entry,'bind',entry_bind):
    ck(v._tk_dialog('synthetic private view','synthetic warning',hidden=True,ok_label='Close',timeout=0,allow_copy=False,view_value=SECRET,view_remask_seconds=0) is True)
ck(closed==[''] and not clipboard)
# Copy failure is reported to the human, not a plaintext exception/log, and
# does not close the window or claim the clipboard was preserved/cleared.
class CopyFailure(Hidden):
    def clipboard_append(self,value,*a,**kw):raise RuntimeError(value)
    def wait_window(self,window=None):
        next(w for w in widgets(self) if isinstance(w,tk.Button) and w.cget('text')=='Copy password').invoke()
        status=[w.cget('text') for w in widgets(self) if isinstance(w,tk.Label)]
        ck(any('copy not confirmed' in x for x in status) and all(SECRET not in x for x in status) and not self.dead)
        next(w for w in widgets(self) if isinstance(w,tk.Button) and w.cget('text')=='Close').invoke()
clipboard.clear();closed.clear()
with patch.object(tk,'Tk',CopyFailure),contextlib.redirect_stderr(io.StringIO()) as err:
    ck(v._tk_dialog('synthetic private view','synthetic warning',hidden=True,ok_label='Close',timeout=0,allow_copy=False,view_value=SECRET) is True)
ck(closed==[''] and clipboard==[('clear',None)] and SECRET not in err.getvalue())
class Tiny(Hidden):
    def winfo_screenwidth(self):return 639
    def deiconify(self,*a,**kw):raise AssertionError('unsafe display presented')
with patch.object(tk,'Tk',Tiny):
    try:v._tk_dialog('synthetic','warning',hidden=True,ok_label='Close',timeout=0,allow_copy=False,view_value=SECRET)
    except v.VaultKitError:ck(True)
    else:ck(False)
print('REVEAL CHECKS',n,'PASS (withdrawn synthetic widgets, clipboard intercepted)')
