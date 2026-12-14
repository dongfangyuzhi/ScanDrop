import json, tempfile, threading, unittest
from pathlib import Path
from unittest.mock import patch, Mock
import main as m

class Updates(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(dir='.')
        self.addCleanup(temp.cleanup)
        base=Path(temp.name).resolve()/'app'
        base.mkdir()
        self.exe=base/'ScanDrop.exe'
        self.cfg=base/'settings.json'
        self.source=base/'download.exe'
        self.exe.write_bytes(b'old')
        self.source.write_bytes(b'new')
        self.cfg.write_text('{"port":21}')
        self.running=4
        self.new=dict(port=2121,folder=str(base.parent/'inbox'))
        self.start=Mock(side_effect=lambda:setattr(self,'running',4))
        mocks=patch.multiple(m,BASE=base,EXE=self.exe,CFG=self.cfg,
            state=lambda:self.running,stop=lambda:setattr(self,'running',1),
            start_service=self.start,run=Mock(),firewall=Mock())
        mocks.start()
        self.addCleanup(mocks.stop)
        source=patch.object(m.sys,'executable',str(self.source))
        source.start()
        self.addCleanup(source.stop)

    def test_identical(self):
        self.source.write_bytes(b'old')
        with self.exe.open('rb'),patch.object(m,'replace_program') as replace:
            m.install(self.new)
            replace.assert_not_called()
        self.assertEqual(json.loads(self.cfg.read_text()),self.new)

    def test_unlock(self):
        with self.exe.open('rb') as lock:
            t=threading.Timer(.25,lock.close)
            t.start()
            try: m.install(self.new)
            finally: t.join()
        self.assertEqual(self.exe.read_bytes(),b'new')

    def test_locked(self):
        with self.exe.open('rb'),patch.object(m.time,'sleep') as wait:
            with self.assertRaisesRegex(RuntimeError,'无法替换'): m.install(self.new)
            self.assertEqual(wait.call_count,20)
        self.assert_restored()

    def assert_restored(self):
        self.assertEqual(self.exe.read_bytes(),b'old')
        self.assertEqual(json.loads(self.cfg.read_text()),dict(port=21))
        self.assertEqual(self.running,4)

    def test_failed_start(self):
        self.start.side_effect=[RuntimeError('启动失败'),None]
        with self.assertRaisesRegex(RuntimeError,'启动失败'): m.install(self.new)
        self.assertEqual(self.start.call_count,2)
        self.assertEqual(self.exe.read_bytes(),b'old')
        self.assertEqual(json.loads(self.cfg.read_text()),dict(port=21))

    def test_stopped(self):
        self.running=1
        m.install(self.new)
        self.assertEqual(self.running,4)

