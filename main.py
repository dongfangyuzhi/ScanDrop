import tempfile



import sys, os, socket, secrets, hashlib, re, json, shutil, subprocess, time, threading, ctypes
from pathlib import Path
import win32service as svc, win32serviceutil as su, servicemanager, pywintypes
from pyftpdlib.authorizers import DummyAuthorizer, AuthenticationFailed
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer
from pyftpdlib.ioloop import IOLoop
from pyftpdlib.filesystems import AbstractedFS

NAME='ScanDropFTP'
BASE=Path(os.environ['ProgramFiles'])/NAME
EXE=BASE/'ScanDrop.exe'
CFG=BASE/'settings.json'

def digest(password,salt):
    return hashlib.pbkdf2_hmac('sha256',password.encode(),salt.encode(),200000).hex()

class Inbox(AbstractedFS):
    def open(self, filename, mode):
        p=Path(filename)
        if mode!='wb' or p.parent!=Path(self.root) or p.suffix.lower() not in ('.pdf','.jpg','.jpeg','.tif','.tiff','.png','.bmp','.xps') or re.search(r'[<>:"|?*\x00-\x1f]',p.name) or p.is_reserved():
            raise PermissionError(13,'Unsupported file')
        for i in range(10000):
            target=p if not i else p.with_name(f'{p.stem} ({i}){p.suffix}')
            try: return open(str(target),'xb')
            except FileExistsError: continue
        raise FileExistsError(17,'Too many duplicates')

def server(c,host='0.0.0.0'):
    import logging
    logging.disable(logging.INFO)
    class Auth(DummyAuthorizer):
        def validate_authentication(self,username,password,handler):
            if username!=c['user'] or not secrets.compare_digest(digest(password,c['salt']),c['hash']):
                raise AuthenticationFailed('Login failed')
    class Handler(FTPHandler):
        proto_cmds={k:v for k,v in FTPHandler.proto_cmds.items() if k not in ('STOU','APPE','REST')}
        abstracted_fs=Inbox
        authorizer=Auth()
        passive_ports=range(51000,51011)
        banner='ScanDrop ready'
        def on_incomplete_file_received(self,file):
            Path(file).unlink(missing_ok=True)
    Handler.authorizer.add_user(c['user'],'',c['folder'],perm='elw')
    s=FTPServer((host,c['port']),Handler,ioloop=IOLoop())
    s.max_cons=40
    s.max_cons_per_ip=10
    return s

class Service(su.ServiceFramework):
    _svc_name_=NAME
    _svc_display_name_='ScanDrop FTP'
    def __init__(self,args):
        super().__init__(args)
        self.stop=threading.Event()
    def SvcStop(self):
        self.ReportServiceStatus(svc.SERVICE_STOP_PENDING)
        self.stop.set()
    def SvcRun(self):
        try:
            s=server(json.loads(CFG.read_text('utf8')))
            self.ReportServiceStatus(svc.SERVICE_RUNNING)
            try:
                while not self.stop.is_set():
                    s.serve_forever(timeout=.25,blocking=False,handle_exit=False)
            finally: s.close_all()
        except Exception as e:
            servicemanager.LogErrorMsg(str(e))
            raise

def state():
    try: return su.QueryServiceStatus(NAME)[1]
    except pywintypes.error as e:
        if e.winerror==1060: return 0
        raise

def stop():
    if state() not in (0,1):
        if state()!=3: su.StopService(NAME)
        su.WaitForServiceStatus(NAME,1,15)

def run(tool,*args,optional=False):
    r=subprocess.run([str(Path(os.environ['SystemRoot'])/'System32'/tool),*args],capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW)
    if r.returncode and not optional: raise RuntimeError((r.stdout+r.stderr).decode('mbcs','replace'))

def firewall(c=None):
    args=['advfirewall','firewall']
    run('netsh.exe',*args,'delete','rule','name='+NAME,'program='+str(EXE),optional=True)
    if c and c['firewall']:
        run('netsh.exe',*args,'add','rule','name='+NAME,'dir=in','action=allow','profile=private,domain','program='+str(EXE),'protocol=TCP','localport='+str(c['port'])+',51000-51010','remoteip='+ (c['ip'] or 'LocalSubnet'))

def register_service(manager):
    return svc.CreateService(manager,NAME,'ScanDrop FTP',svc.SERVICE_QUERY_STATUS,
                svc.SERVICE_WIN32_OWN_PROCESS,svc.SERVICE_AUTO_START,svc.SERVICE_ERROR_NORMAL,
                f'"{EXE}" --service',None,0,None,r'NT AUTHORITY\LocalService',None)

def scan_folder(value):
    folder=Path(value)
    if not folder.is_absolute() or not re.fullmatch('[A-Za-z]:',folder.drive) or not folder.name or '..' in folder.parts:
        raise ValueError('请选择本地磁盘中的文件夹，不能选择盘符根目录')
    if any(x.is_symlink() or x.is_junction() for x in (folder,*folder.parents)):
        raise ValueError('请选择实际目录，不能选择链接目录')
    protected=[Path(os.environ[k]) for k in ('SystemRoot','ProgramFiles','ProgramFiles(x86)','ProgramData') if k in os.environ]
    if any(folder.is_relative_to(x) or x.is_relative_to(folder) for x in protected+[BASE]) or folder in (Path.home(),Path.home().parent):
        raise ValueError('请选用专门存放扫描件的文件夹，避开系统目录和用户根目录')
    return folder

def fingerprint(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').digest()


def replace_program(source):
    # SCM may report STOPPED before the one-file launcher releases its image.
    for attempt in range(21):
        try:
            os.replace(source,EXE)
            return
        except OSError as exc:
            if not isinstance(exc,PermissionError) and getattr(exc,'winerror',0) not in (5,32,33):
                raise
            if attempt==20:
                raise RuntimeError('等待 10 秒后仍无法替换服务程序。请关闭其他 ScanDrop 窗口，检查安装目录权限或安全软件的拦截记录。') from exc
            time.sleep(.5)


def start_service():
    try: su.StartService(NAME)
    except pywintypes.error as exc:
        if exc.winerror==5:
            raise RuntimeError('Windows 拒绝启动服务（错误 5）。请检查 LocalService 文件权限和系统安全日志。') from exc
        raise
    su.WaitForServiceStatus(NAME,4,20)


def create_service():
    manager=svc.OpenSCManager(None,None,svc.SC_MANAGER_CREATE_SERVICE)
    try:
        handle=register_service(manager)
        svc.CloseServiceHandle(handle)
    finally:
        svc.CloseServiceHandle(manager)


def install(c):
    BASE.mkdir(exist_ok=True)
    # Process-wide file lock also covers concurrent elevated management windows.
    import msvcrt
    with (BASE/'apply.lock').open('a+b') as lock:
        lock.seek(0)
        try: msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
        except OSError as exc:
            raise RuntimeError('另一个窗口正在应用配置，请稍后重试。') from exc
        work=Path(tempfile.mkdtemp(prefix='apply-',dir=BASE))
        try: apply_changes(c,Path(sys.executable),work)
        finally:
            if not (work/'keep').exists(): shutil.rmtree(work,ignore_errors=True)


def service_access(path,program):
    # A same-volume rename retains the staging directory's restrictive ACL.
    import win32security as sec
    flags=sec.DACL_SECURITY_INFORMATION
    acl=sec.GetFileSecurity(str(path),flags).GetSecurityDescriptorDacl()
    if acl is None:
        raise RuntimeError('无法确认文件访问权限，请使用 NTFS 系统盘。')
    rights=0x1200a9 if program else 0x120089  # read + execute / read only
    sid=sec.ConvertStringSidToSid('S-1-5-19')
    for i in range(acl.GetAceCount()):
        header,mask,who=acl.GetAce(i)
        if header[0]==sec.ACCESS_ALLOWED_ACE_TYPE and who==sid and mask & rights==rights:
            return
    acl.AddAccessAllowedAceEx(sec.ACL_REVISION,0,rights,sid)
    sec.SetNamedSecurityInfo(str(path),sec.SE_FILE_OBJECT,flags,None,None,acl,None)


def apply_changes(c,source,work):
    previous=state()
    if previous not in (0,1,4):
        raise RuntimeError('服务正在切换状态，请稍后再试。')
    old=json.loads(CFG.read_text('utf8')) if CFG.exists() else None
    existing=EXE.exists()
    upgrade=not existing or (source!=EXE and fingerprint(source)!=fingerprint(EXE))
    if upgrade:
        shutil.copyfile(source,work/'new.exe')
        if existing: shutil.copyfile(EXE,work/'old.exe')
    if old is not None: shutil.copyfile(CFG,work/'old.json')
    (work/'new.json').write_text(json.dumps(c),'utf8')
    for staged in work.iterdir():
        service_access(staged,staged.suffix=='.exe')
    if not upgrade:
        service_access(EXE,True)
    folder=scan_folder(c['folder'])
    folder.mkdir(parents=True,exist_ok=True)
    run('icacls.exe',str(folder),'/grant','*S-1-5-19:(OI)(CI)M')
    replaced=configured=created=rules=False
    try:
        stop()
        if upgrade:
            replace_program(work/'new.exe')
            replaced=True
        (work/'new.json').replace(CFG)
        configured=True
        if not previous:
            create_service()
            created=True
        else: run('sc.exe','config',NAME,'start=','auto')
        run('sc.exe','failure',NAME,'reset=','86400','actions=','restart/10000/restart/30000/restart/60000')
        rules=True
        firewall(c)
        start_service()
    except Exception as exc:
        try:
            if configured: stop()
            if created: run('sc.exe','delete',NAME)
            if configured:
                if old is None: CFG.unlink(missing_ok=True)
                else: (work/'old.json').replace(CFG)
            if replaced:
                if existing: replace_program(work/'old.exe')
                else: EXE.unlink(missing_ok=True)
            policy_error=''
            if rules:
                try: firewall(old if previous else None)
                except Exception as err: policy_error=f' 防火墙规则恢复失败，请核对网络设置。{err}'
            if previous==4 and state()==1: start_service()
            result=('原服务已恢复运行。' if previous==4 and state()==4 else '未启用新设置。')+policy_error
        except Exception as restore:
            (work/'keep').touch()
            raise RuntimeError(f'{exc}\n恢复未完成，请检查服务状态。{restore}\n恢复文件目录：{work}') from exc
        raise RuntimeError(f'{exc}\n{result}') from exc


def edition():
    import winreg
    build=sys.getwindowsversion().build
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'SOFTWARE\Microsoft\Windows NT\CurrentVersion') as k:
            key=winreg.QueryValueEx(k,'EditionID')[0]
    except OSError: key='版本无法读取'
    title={'Core':'家庭版','CoreSingleLanguage':'家庭单语言版','CoreCountrySpecific':'家庭中文版',
           'Professional':'专业版','Enterprise':'企业版','EnterpriseS':'企业版 LTSC',
           'Education':'教育版','ProfessionalEducation':'专业教育版','ProfessionalWorkstation':'专业工作站版'}.get(key,key)
    return f'Windows {11 if build>=22000 else 10} {title}  ·  x64  ·  Build {build}'

def policy():
    import pythoncom as com
    try:
        obj=com.CoCreateInstance('HNetCfg.FwPolicy2',None,com.CLSCTX_INPROC_SERVER,com.IID_IDispatch)
    except com.com_error: return None,None
    def read(name):
        try: return obj.Invoke(obj.GetIDsOfNames(name),0,com.DISPATCH_PROPERTYGET,True)
        except com.com_error: return None
    return read('CurrentProfileTypes'),read('LocalPolicyModifyState')

def network_report(profile,mode):
    networks='、'.join(title for bit,title in [(1,'域'),(2,'专用'),(4,'公用')] if (profile or 0)&bit)
    lines=['当前网络  '+(networks or '无法读取'),
           {0:'本地防火墙策略允许修改。',1:'组织策略覆盖本地规则，请联系管理员核对放行设置。',2:'入站连接被阻止，请联系管理员。'}.get(mode,'无法读取防火墙策略，需实际试扫确认。')]
    if (profile or 0)&4: lines.append('公用网络不在自动放行范围内。')
    return '\n'.join(lines)

def diagnostics():
    lines=[edition(),network_report(*policy())]
    for item in ('MpsSvc',NAME):
        try:
            code=su.QueryServiceStatus(item)[1]
            status={1:'已停止',4:'运行中'}.get(code,'切换中')
        except pywintypes.error as e: status='未安装' if e.winerror==1060 else '无法读取'
        lines.append(item+'  '+status)
    lines.append('检查仅反映本机当前状态，不能确认打印机是否能连接。')
    return '\n'.join(lines)

def gui():
    import tkinter as tk
    from tkinter import filedialog,messagebox
    import ipaddress
    root=tk.Tk()
    root.title('扫描收件助手  ·  ScanDrop 0.2.5 x64')
    root.resizable(False,False)
    root.configure(bg='white',padx=28,pady=22)
    root.option_add('*Font','{Microsoft YaHei UI} 10')
    old=json.loads(CFG.read_text('utf8')) if CFG.exists() else {}
    def label(text,row,col=0,span=1,color='#42556b',size=10):
        w=tk.Label(root,text=text,bg='white',fg=color,font=('Microsoft YaHei UI',size))
        w.grid(row=row,column=col,columnspan=span,sticky='w',pady=5)
        return w
    def button(text,fn,row,col,primary=False):
        tk.Button(root,text=text,command=fn,bg='#006858' if primary else '#edf2f5',fg='white' if primary else '#203749',relief='flat',padx=12,pady=6,cursor='hand2').grid(row=row,column=col,padx=4,pady=6,sticky='ew')
    assets=Path(__file__).resolve().parent
    root.iconbitmap(str(assets/'logo.ico'))
    header=tk.Frame(root,bg='white')
    header.grid(row=0,column=0,columnspan=2,sticky='w',pady=(0,6))
    root.brand=tk.PhotoImage(file=str(assets/'brand.png'))
    tk.Label(header,image=root.brand,bg='white',bd=0).grid(row=0,column=0,rowspan=2,padx=(0,11))
    tk.Label(header,text='扫描收件助手',font=('Microsoft YaHei UI',15,'bold'),bg='white',fg='#15334a',pady=0).grid(row=0,column=1,sticky='w')
    tk.Label(header,text='ScanDrop',font=('Microsoft YaHei UI',9),bg='white',fg='#006961',pady=0).grid(row=1,column=1,sticky='w')
    status=label('',0,2,1,'#006858')
    ips=socket.gethostbyname_ex(socket.gethostname())[2]
    label('本机 IPv4    '+'   /   '.join(ips),1,0,3)
    fields={}
    for i,(key,title,value) in enumerate([('port','FTP 端口','21'),('user','登录账号','scan'),('password','登录密码','' if old else secrets.token_hex(6)),('ip','打印机 IP',''),('folder','保存目录',str(Path.home()/'Documents'/'ScanDrop'))],2):
        label(title,i)
        v=fields[key]=tk.StringVar(value=old.get(key,value))
        e=tk.Entry(root,textvariable=v,width=32,relief='solid',bd=1,show='*' if key=='password' else '',state='readonly' if key=='folder' else 'normal')
        e.grid(row=i,column=1,ipady=5)
        if key=='password': pwd=e
    def choose():
        current=Path(fields['folder'].get())
        d=filedialog.askdirectory(title='选择扫描件直接保存到的文件夹',initialdir=str(current if current.is_dir() else current.parent),mustexist=True)
        if d: fields['folder'].set(str(scan_folder(d)))
    button('显示 / 隐藏',lambda:pwd.configure(show='' if pwd.cget('show') else '*'),4,2)
    button('选择文件夹',choose,6,2)
    label('留空限本地子网',5,2)
    fw=tk.BooleanVar(value=old.get('firewall',True))
    tk.Checkbutton(root,text='配置专用网络和域网络防火墙规则',variable=fw,bg='white').grid(row=7,columnspan=3,sticky='w')
    label('打印机地址注册时，地址路径填/',8,0,3,size=9)
    label('已设置的密码留空可沿用。应用设置会重启服务，请避开扫描时段。',9,0,3,size=9)
    notice=tk.Frame(root,bg='#fff3df',padx=10,pady=6)
    notice.grid(row=10,column=0,columnspan=3,sticky='ew',pady=(3,6))
    for line in ('仅限于可信局域网使用。FTP 账号、密码和文件均以明文传输。',
                 '停止使用后，请点击「卸载服务」。关闭窗口后服务仍会运行。'):
        tk.Label(notice,text=line,bg='#fff3df',fg='#804000',font=('Microsoft YaHei UI',9,'bold'),anchor='w').pack(fill='x')
    def apply():
        c={k:v.get() for k,v in fields.items()}
        c['firewall']=fw.get()
        pw=c.pop('password')
        if not re.fullmatch('[a-zA-Z0-9_.-]{1,32}',c['user']): raise ValueError('账号请用英文、数字或 . _ -')
        c['ip']=c['ip'].strip()
        if c['ip']:
            try: ipaddress.IPv4Address(c['ip'])
            except ValueError: raise ValueError('打印机 IP 请填 IPv4 地址或留空。斜杠 / 填在打印机地址注册页的路径栏。')
        if c['firewall']:
            profile,mode=policy()
            if (profile==4 or mode in (1,2)) and not messagebox.askokcancel('网络限制',network_report(profile,mode)+'\n仍要应用设置吗？'):
                return
        c['port']=int(c['port'])
        if not 1<=c['port']<=65535 or 51000<=c['port']<=51010: raise ValueError('端口无效或与被动端口冲突')
        if pw:
            if len(pw)<8: raise ValueError('密码至少 8 位')
            c['salt']=secrets.token_hex(16)
            c['hash']=digest(pw,c['salt'])
        elif old: c.update(salt=old['salt'],hash=old['hash'])
        else: raise ValueError('请设置密码')
        if old.get('folder')!=c['folder'] and not messagebox.askokcancel('确认保存目录',
            f"扫描件将直接保存到 {c['folder']}。\n服务将获得该目录及其内容的修改权限，FTP 用户可查看文件名。请使用扫描专用目录。\n原有文件不会移动。"):
            return
        install(c)
        old.update(c)
        messagebox.showinfo('已启动','已开启静默开机自启。请记录密码，关闭窗口后仍可接收扫描件。')
    def remove():
        if messagebox.askyesno('卸载服务','移除服务和防火墙规则？保留扫描件、程序和配置。'):
            stop()
            if state(): run('sc.exe','delete',NAME)
            firewall()
    def refresh():
        status.config(text={0:'未安装',1:'已停止',4:'● 运行中'}.get(state(),'切换中'))
        root.after(1500,refresh)
    root.report_callback_exception=lambda t,e,b:messagebox.showerror('操作未完成',str(e))
    button('停止服务',stop,11,0)
    button('应用并开启开机自启',apply,11,1,True)
    button('卸载服务',remove,11,2)
    button('环境检查',lambda:messagebox.showinfo('本机环境检查',diagnostics()),12,0)
    button('打开保存目录',lambda:os.startfile(fields['folder'].get()),12,1)
    refresh()
    root.mainloop()

if __name__=='__main__':
    if sys.argv[1:]==['--service']:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(Service)
        servicemanager.StartServiceCtrlDispatcher()
    elif sys.argv[1:]==['--test']:
        from check import test
        try:
            # Invalid SCM handle exercises the real pywin32 argument parser without creating a service.
            try:
                register_service(0)
            except pywintypes.error as err:
                if err.winerror != 6: raise
            else:
                raise AssertionError('Invalid handle accepted')
            assert '组织策略' in network_report(1,1)
            assert '公用网络' in network_report(4,0)
            assert '入站连接' in network_report(2,2)
            assert '无法读取' in network_report(None,None)
            diagnostics()
            from check import check_permissions
            check_permissions(service_access)
            test(server,digest)
        except Exception:
            import traceback
            Path('test.log').write_text(traceback.format_exc(),'utf8')
            sys.exit(1)
        Path('test.log').write_text('PASS','utf8')
    elif not ctypes.windll.shell32.IsUserAnAdmin():
        ctypes.windll.shell32.ShellExecuteW(None,'runas',sys.executable,None,None,1)
    else: gui()


