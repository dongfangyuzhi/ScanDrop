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
