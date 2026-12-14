import ftplib,io,threading,tempfile
from pathlib import Path

def test(server,digest):
    with tempfile.TemporaryDirectory(dir='.') as d:
        p=Path(d).resolve()
        s=server(dict(user='scan',salt='salt',hash=digest('12345678','salt'),port=0,folder=str(p)),'127.0.0.1')
        done=threading.Event()
        def loop():
            while not done.is_set(): s.serve_forever(timeout=.1,blocking=False,handle_exit=False)
        t=threading.Thread(target=loop,daemon=True)
        t.start()
        try:
            f=ftplib.FTP(timeout=8)
            f.connect(*s.socket.getsockname())
            f.login('scan','12345678')
            for n in [1,2]:
                f.set_pasv(n==1)
                f.storbinary('STOR 扫描.pdf',io.BytesIO(bytes([n])))
            assert (p/'扫描.pdf').read_bytes()==b'\x01'
            assert (p/'扫描 (1).pdf').read_bytes()==b'\x02'
            for fn in [lambda:f.delete('扫描.pdf'),lambda:f.retrbinary('RETR 扫描.pdf',print),lambda:f.storbinary('STOR bad.exe',io.BytesIO(b'x'))]:
                try: fn()
                except ftplib.error_perm: continue
                raise AssertionError()
            f.quit()
        finally:
            done.set()
            t.join()
            s.close_all()
    print('PASS')

def check_permissions(grant):
    import win32security as sec
    with tempfile.TemporaryDirectory(dir='.') as root:
        with tempfile.TemporaryDirectory(dir=root) as stage:
            for name,program,mask in [('app.exe',True,0x1200a9),('settings.json',False,0x120089)]:
                file=Path(stage)/name
                file.write_bytes(b'test')
                grant(file,program)
                target=file.replace(Path(root)/name)
                grant(target,program)
                acl=sec.GetFileSecurity(str(target),sec.DACL_SECURITY_INFORMATION).GetSecurityDescriptorDacl()
                entries=[acl.GetAce(i) for i in range(acl.GetAceCount())]
                assert [m for h,m,s in entries if h[0]==0 and sec.ConvertSidToStringSid(s)=='S-1-5-19']==[mask]
