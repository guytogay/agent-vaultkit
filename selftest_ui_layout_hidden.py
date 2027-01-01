import tkinter as tk, tkinter.font as tkfont
from unittest.mock import patch
import vaultkit as v
from pathlib import Path
import tempfile,contextlib,io
# Capture real dialog text in memory with fake values, never show it.
prompts=[]
queue=iter(['fixture-user','synthetic-value','fixture-master','fixture-master'])
def ask(title,prompt,**kw):
    prompts.append((title,prompt,dict(kw,has_entry=True,allow_copy=not kw.get('hidden',False))));return next(queue)
def confirm(title,prompt,**kw):
    prompts.append((title,prompt,dict(kw,has_entry=False,hidden=False)));return False
with tempfile.TemporaryDirectory() as td,patch.object(v,'dialog_ask',side_effect=ask),patch.object(v,'dialog_confirm',side_effect=confirm),contextlib.redirect_stderr(io.StringIO()):
    v.main(['capture','--language','zh-CN','--id','CRED-DEMO-01','-o',str(Path(td)/'demo.vk'),'--ask-username','--system','合成测试服务','--requester','合成测试 Agent','--hint','仅供界面布局检查'])
with patch.object(v,'dialog_ask',side_effect=lambda title,prompt,**kw:(prompts.append((title,prompt,dict(kw,has_entry=True,allow_copy=False))),None)[1]),contextlib.redirect_stderr(io.StringIO()):
    v.main(['exec','--language','zh-CN','--label','合成命令预览：布局检验','--requester','合成测试 Agent','--hint','仅供界面布局检查','--','/synthetic/program','a b','a\u202eb','Z'*600,*['参'*32]*20])
original=tk.Tk;results=[];safe_refusals=[]
def widgets(w):
    for c in w.winfo_children():
        yield c;yield from widgets(c)
for sw,sh in [(1440,900),(1280,720),(1024,600),(800,600),(640,480)]:
    for index,(title,prompt,kwargs) in enumerate(prompts):
        phases=dict(deiconify=False,wait=False)
        class Hidden(original):
            def __init__(self,*a,**kw):
                super().__init__(*a,**kw); self.withdraw();self.geom=[]
            def attributes(self,*a,**kw):return None # no topmost
            def deiconify(self,*a,**kw):phases['deiconify']=True # never present actual approval
            def lift(self,*a,**kw):return None
            def focus_force(self,*a,**kw):return None
            def grab_set(self,*a,**kw):return None
            def winfo_screenwidth(self):return sw
            def winfo_screenheight(self):return sh
            def geometry(self,spec=None):
                if spec is not None:self.geom.append(spec)
                return super().geometry(spec)
            def wait_window(self,window=None):
                phases['wait']=True
                assert self.state()=='withdrawn'
                self.update_idletasks()
                b=[x for x in widgets(self) if isinstance(x,tk.Button)]
                labels=[x for x in widgets(self) if isinstance(x,tk.Label)]
                exp=[x for x in b if '查看完整命令' in x.cget('text')]
                texts=[x for x in widgets(self) if isinstance(x,tk.Text)]
                # In the actual platform font, path summary lines may be
                # pixel-fitted before display. The expanded argv is never
                # fitted or shortened, so its exact raw text is checked below.
                w=min(500,sw-40)
                def expected(widget):
                    f=tkfont.Font(root=self,font=widget.cget('font'))
                    return v._fit_path_lines(prompt,f.measure,w-54)
                if labels:
                    assert len(labels)==1 and labels[0].cget('text')==expected(labels[0])
                    prompt_widget=labels[0]
                else:
                    matches=[x for x in texts if x.get('1.0','end-1c')==expected(x)]
                    assert len(matches)==1 and matches[0].cget('state')=='disabled' and matches[0].cget('yscrollcommand')
                    prompt_widget=matches[0]
                nfont=tkfont.Font(root=self,font=prompt_widget.cget('font'))
                summary=dict(screen=(sw,sh),index=index,geom=self.geom[-1],request=(self.winfo_reqwidth(),self.winfo_reqheight()),font=nfont.actual(),han=nfont.measure('加密主密码'),buttons=[(x.cget('text'),x.winfo_reqwidth()) for x in b],prompt_label=(prompt_widget.winfo_reqwidth(),prompt_widget.winfo_reqheight()))
                if exp:
                    exp[0].invoke();self.update_idletasks()
                    tx=[x for x in widgets(self) if isinstance(x,tk.Text)]
                    tx=[x for x in tx if x.get('1.0','end-1c')==kwargs['expand_text']]
                    assert len(tx)==1 and tx[0].cget('state')=='disabled'
                    summary['expanded']=dict(geom=self.geom[-1],request=(self.winfo_reqwidth(),self.winfo_reqheight()),text_req=(tx[0].winfo_reqwidth(),tx[0].winfo_reqheight()),scroll=bool(tx[0].cget('yscrollcommand')))
                results.append(summary)
                self.destroy()
        token=v._UI_LANGUAGE.set('zh-CN')
        try:
            with patch.object(tk,'Tk',Hidden),patch.object(tk.Entry,'get',side_effect=AssertionError('no authorization value may be read in layout fixture')),patch.object(v,'_osascript_ask',side_effect=AssertionError('unexpected fallback')),patch.object(v,'_osascript_confirm',side_effect=AssertionError('unexpected fallback')),patch.object(v,'_dialog_backend',return_value=''):
                try:
                    if kwargs['has_entry']:
                        v.dialog_ask('DEMO · '+title,prompt,hidden=kwargs.get('hidden',False),timeout=kwargs.get('timeout',0),expand_text=kwargs.get('expand_text',''))
                    else:
                        v.dialog_confirm('DEMO · '+title,prompt,ok_label=kwargs.get('ok_label','Save'),timeout=kwargs.get('timeout',0))
                except v.VaultKitError as exc:
                    # Actual font metrics can make the minimum-sized display
                    # unsafe. A controlled 203 (main mapping verified below)
                    # before presentation is a pass, never a clipped approval.
                    assert (sw,sh)==(640,480) and str(exc)=='dialog contents cannot fit safely on this display; no approval shown' and v.EXIT_ERROR==203
                    assert not phases['deiconify'] and not phases['wait']
                    safe_refusals.append((sw,sh,index))
                else:
                    assert phases['deiconify'] and phases['wait']
        finally:v._UI_LANGUAGE.reset(token)
import re
for r in results:
    for a in (r,r.get('expanded')):
        if a is None:continue
        dimensions=tuple(map(int,re.match(r'(\d+)x(\d+)',a['geom']).groups()))
        assert a['request'][0]<=dimensions[0] and a['request'][1]<=dimensions[1],r
    assert r['han']>0 and all(w>0 for _,w in r['buttons']),r
    print(r)
assert len(results)+len(safe_refusals)==5*len(prompts)
print('WITHDRAWN LAYOUT CHECKS',len(results)+len(safe_refusals),'PASS',len(results),'fit,',len(safe_refusals),'safe 203 refusal(s)',safe_refusals)

# Tiny display rejects before any ability to approve, and never falls back
# to an AppleScript prompt. Test actual Tk root geometry with withheld mapping.
for tiny_size in ((480,360),(360,320),(639,480),(640,479)):
    class Tiny(original):
        def __init__(self,*a,**kw):
            super().__init__(*a,**kw);self.withdraw()
        def winfo_screenwidth(self):return tiny_size[0]
        def winfo_screenheight(self):return tiny_size[1]
        def deiconify(self,*a,**kw):raise AssertionError('invalid geometry presented approval')
        def wait_window(self,*a,**kw):raise AssertionError('invalid geometry waited for user')
    with patch.object(tk,'Tk',Tiny),patch.object(v,'_osascript_ask',side_effect=AssertionError('unexpected fallback')),patch.object(v,'_dialog_backend',return_value=''):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            rc=v.main(['exec','--language','zh-CN','--label','synthetic','--','/synthetic/program','x'*1000])
        assert rc==203 and 'vaultkit-error: 203' in err.getvalue() and '640x480' in err.getvalue(),(tiny_size,rc,err.getvalue())
print('TINY DISPLAY REFUSALS 4 PASS')

# At an otherwise supported size, an unexpectedly oversized effective layout
# (e.g. font scaling) is equally unsafe and must never expose an approval.
class Oversized(original):
    def __init__(self,*a,**kw):
        super().__init__(*a,**kw);self.withdraw()
    def winfo_screenwidth(self):return 640
    def winfo_screenheight(self):return 480
    def winfo_reqheight(self):return 401
    def deiconify(self,*a,**kw):raise AssertionError('oversized approval presented')
    def wait_window(self,*a,**kw):raise AssertionError('oversized approval waited')
with patch.object(tk,'Tk',Oversized),patch.object(v,'_osascript_ask',side_effect=AssertionError('unexpected fallback')),patch.object(v,'_dialog_backend',return_value=''):
    with contextlib.redirect_stderr(io.StringIO()) as err:
        rc=v.main(['exec','--language','zh-CN','--label','synthetic','--','/synthetic/program','x'*1000])
    assert rc==203 and 'cannot fit safely' in err.getvalue()
print('OVERSIZED EFFECTIVE GEOMETRY REFUSAL 1 PASS')

# Effective display shrinks while approval is pending. Real Tk widgets stay
# withdrawn; no synthetic credential may be read and no child may start.
for action in ('expand','ok','save','normal'):
    class RuntimeChange(original):
        def __init__(self,*a,**kw):
            super().__init__(*a,**kw);self.withdraw();self.smaller=False
        def attributes(self,*a,**kw):return None
        def deiconify(self,*a,**kw):return None
        def lift(self,*a,**kw):return None
        def focus_force(self,*a,**kw):return None
        def grab_set(self,*a,**kw):return None
        def winfo_screenwidth(self):return 480 if self.smaller else 800
        def winfo_screenheight(self):return 360 if self.smaller else 600
        def wait_window(self,*a,**kw):
            assert self.state()=='withdrawn'
            self.smaller=action!='normal'
            buttons=[x for x in widgets(self) if isinstance(x,tk.Button)]
            if action=='expand':
                next(b for b in buttons if '查看完整命令' in b.cget('text')).invoke()
            elif action=='save':
                next(b for b in buttons if b.cget('text')=='保存').invoke()
            else:
                if action=='normal':
                    ent=next(x for x in widgets(self) if isinstance(x,tk.Entry))
                    assert ent.cget('show')=='•' and not int(ent.cget('exportselection'))
                    ent.insert(0,'synthetic')
                    next(b for b in buttons if '查看完整命令' in b.cget('text')).invoke()
                    exact=next(t for t in widgets(self) if isinstance(t,tk.Text) and t.get('1.0','end-1c')=='fixture full command')
                    assert exact.cget('state')=='disabled' and exact.cget('yscrollcommand')
                next(b for b in buttons if b.cget('text')=='确定').invoke()
    with patch.object(tk,'Tk',RuntimeChange),patch.object(v,'_osascript_ask',side_effect=AssertionError('unexpected fallback')),patch.object(v,'_osascript_confirm',side_effect=AssertionError('unexpected fallback')),patch.object(v,'_dialog_backend',return_value=''):
        if action=='normal':
            token=v._UI_LANGUAGE.set('zh-CN')
            try:
                assert v.dialog_ask('synthetic','long prompt',hidden=True,expand_text='fixture full command')=='synthetic'
            finally:v._UI_LANGUAGE.reset(token)
        else:
            with patch.object(tk.Entry,'get',side_effect=AssertionError('refused layout must not read typed value')),contextlib.redirect_stderr(io.StringIO()) as err:
                if action=='save':
                    with tempfile.TemporaryDirectory() as td:
                        target=Path(td)/'fixture.vk'
                        with patch.object(v,'dialog_ask',side_effect=['fixture-user','synthetic-value','fixture-master','fixture-master']):
                            rc=v.main(['capture','--language','zh-CN','--id','CRED-FIXTURE-UI','--ask-username','-o',str(target)])
                        assert not target.exists()
                else:
                    with patch.object(v.subprocess,'Popen',side_effect=AssertionError('no command may start')):
                        rc=v.main(['exec','--language','zh-CN','--label','synthetic','--','/synthetic/program','x'*1000])
                assert rc==203 and 'no approval granted' in err.getvalue(),(action,rc,err.getvalue())
print('RUNTIME DISPLAY GUARD 4 PASS (expand/OK/Save refusal and normal approval)')
