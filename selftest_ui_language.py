"""Synthetic language contract; no actual GUI, clipboard or credentials."""
import os, tempfile, pathlib, contextlib, io, sys, subprocess
from unittest.mock import patch
import vaultkit as v
n=0
def ck(ok):
    global n
    assert ok
    n+=1
with patch.dict(os.environ,{'LANG':'zh_CN.UTF-8'},clear=True):ck(v._choose_language()=='zh-CN')
with patch.dict(os.environ,{'LANG':'en_US.UTF-8','LC_ALL':'zh_TW.UTF-8'},clear=True):ck(v._choose_language()=='zh-CN')
with patch.dict(os.environ,{'LANG':'zh_CN.UTF-8','LC_ALL':'C'},clear=True):ck(v._choose_language()=='en')
with patch.dict(os.environ,{},clear=True),patch.object(v.locale,'getlocale',return_value=('Chinese_China','936')):ck(v._choose_language()=='zh-CN')
with patch.dict(os.environ,{},clear=True),patch.object(v.locale,'getlocale',side_effect=ValueError):ck(v._choose_language()=='en')
ck(v._choose_language('en')=='en' and v._choose_language('zh-CN')=='zh-CN')
for args in (['--language','zh-CN','exec','--label','x','--','p'],['exec','--language','zh-CN','--label','x','--','p']):
    a=v.build_parser().parse_args(args);ck(a.language=='zh-CN' and a.command==['--','p'])
a=v.build_parser().parse_args(['exec','--label','x','--','p','--language','zh-CN']);ck(a.language=='auto' and a.command[-2:]==['--language','zh-CN'])
t=v._UI_LANGUAGE.set('zh-CN')
try:
    ck(v._dlg_title('Capture',2,4)=='VaultKit · 录入凭据 — 第 2/4 步')
    cmd=['/tmp/tool','x y','a\u202eb','"','', 'Z'*90]
    preview,cut=v._exec_view(cmd);full=v._exec_full(cmd)
    ck(cut and '5 个参数' in preview and '另 58 字符' in preview)
    ck(all(v._quote_arg(x) in full for x in cmd) and '\\u202e' in full)
    ck(v._exec_target(['p','a b','c'])!=v._exec_target(['p','a','b c']))
    ck('身份未经验证' in v._requester_label('fixture'))
    ck(v._button('Cancel')=='取消' and v._button('OK')=='确定' and v._button('Save')=='保存')
    seen=[]
    def osa(script,*args):
        seen.append((script,args));return v.SENTINEL_CANCEL
    with patch.object(v,'_osa_run',side_effect=osa):
        ck(v._osascript_ask('标题','fixture',hidden=True,timeout=5) is None)
        ck('"取消", "显示", "确定"' in seen[-1][0] and 'if b is "取消"' in seen[-1][0] and 'with hidden answer' in seen[-1][0])
        ck(seen[-1][0].count('cancel button "取消"')==2 and 'on error number -128' in seen[-1][0])
        ck(v._osascript_ask('标题','fixture',hidden=False,timeout=5) is None)
        ck('cancel button "取消"' in seen[-1][0] and 'on error number -128' in seen[-1][0])
        ck(v._osascript_confirm('标题','fixture') is False and seen[-1][1][-1]=='保存')
        ck('cancel button "取消"' in seen[-1][0] and 'on error number -128' in seen[-1][0])
    # Compile generated trusted script without executing it or showing a dialog.
    if sys.platform=='darwin' and pathlib.Path('/usr/bin/osacompile').is_file():
        with tempfile.TemporaryDirectory() as td:
            for i,(script,_) in enumerate(seen):
                target=pathlib.Path(td)/f'ui-{i}.scpt'
                cp=subprocess.run(['/usr/bin/osacompile','-o',str(target),'-e',script],capture_output=True,text=True)
                ck(cp.returncode==0 and target.is_file())
    with patch.object(v,'_osa_run',return_value='保存'):ck(v._osascript_confirm('标题','fixture'))
    with patch.object(v,'_osa_run',return_value=v.SENTINEL_TIMEOUT):
        try:v._osascript_ask('标题','fixture',hidden=True,timeout=5)
        except v.DialogTimeout:ck(True)
        else:ck(False)
    # Unsupported full preview remains fail-closed before dialog.
    with patch.object(v.sys,'platform','darwin'),patch.object(v,'_dialog_backend',return_value='osascript'),patch.object(v,'_osa_run') as backend,patch.object(v,'_tk_dialog',side_effect=AssertionError('real GUI forbidden')) as tk:
        try:v.dialog_ask('标题','fixture',hidden=True,expand_text=full)
        except v.VaultKitError:ck(not backend.called and not tk.called)
        else:ck(False)
    # Non-Mac environments take Tk, which must be mocked even when backend
    # env says osascript. No platform may accidentally invoke a real popup.
    for platform in ('win32','linux','darwin'):
        with patch.object(v.sys,'platform',platform),patch.object(v,'_dialog_backend',return_value=''),patch.object(v,'_osa_run') as backend,patch.object(v,'_tk_dialog',side_effect=v._TkUnavailable('synthetic')) as tk:
            try:v.dialog_ask('标题','fixture',hidden=True,expand_text=full)
            except v.VaultKitError:ck(not backend.called and tk.call_count==1)
            else:ck(False)
finally:v._UI_LANGUAGE.reset(t)
with tempfile.TemporaryDirectory() as td:
    out=pathlib.Path(td)/'synthetic.vk'; prompts=[];queue=iter(['fixture-user','synthetic-value','fixture-master','fixture-master'])
    def ask(title,prompt,**kw):
        prompts.append((title,prompt,kw));return next(queue)
    def confirm(title,prompt,**kw):
        prompts.append((title,prompt,kw));return False
    with patch.object(v,'dialog_ask',side_effect=ask),patch.object(v,'dialog_confirm',side_effect=confirm),contextlib.redirect_stderr(io.StringIO()) as err:
        rc=v.main(['capture','--language','zh-CN','--id','CRED-FIXTURE-01','-o',str(out),'--ask-username','--system','fixture','--requester','demo\nAgent'])
    ck(rc==201 and not out.exists() and 'vaultkit-error: 201' in err.getvalue())
    ck(len(prompts)==5 and all('身份未经验证' in z[1] for z in prompts))
    ck('第 1/4 步' in prompts[0][0] and '第 2/4 步' in prompts[1][0] and '输入 1/2' in prompts[2][1] and '输入 2/2' in prompts[3][1] and '第 4/4 步' in prompts[4][0])
    ck([z[2].get('hidden') for z in prompts[:4]]==[False,True,True,True])
    ck('已隐藏（15 个字符）' in prompts[4][1] and 'SHA-256' in prompts[4][1] and 'synthetic-value' not in prompts[4][1] and 'fixture-master' not in prompts[4][1])
    ck(v._UI_LANGUAGE.get()=='en')
    prompts.clear()
    with patch.object(v,'dialog_ask',side_effect=lambda title,prompt,**kw:(prompts.append((title,prompt,kw)),None)[1]),contextlib.redirect_stderr(io.StringIO()):
        rc=v.main(['exec','--language','zh-CN','--label','fixture','--requester','demo','--','p','Z'*90])
    ck(rc==201 and len(prompts)==1 and '将执行' in prompts[0][1] and '用途（申请方自行申报）' in prompts[0][1] and prompts[0][2]['hidden'] and prompts[0][2]['expand_text'])
print('UI LANGUAGE CHECKS',n,'PASS')
