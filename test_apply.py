import main, tkinter as tk, tkinter.messagebox as mb
from pathlib import Path
main.CFG=Path('mock-missing.json')
main.state=lambda:0
saved=[]
errors=[]
main.install=saved.append
mb.showinfo=lambda *a:None
mb.showerror=lambda *a:errors.append(a)
mb.askokcancel=lambda *a:True
main.policy=lambda:(2,0)
def check(root):
    root.withdraw()
    items=root.winfo_children()
    texts=[w.cget('text') for f in items if isinstance(f,tk.Frame) for w in f.winfo_children() if isinstance(w,tk.Label)]
    assert all(any(t in x for x in texts) for t in ('ScanDrop','仅限于可信局域网使用','停止使用后，请点击「卸载服务」'))
    root.update_idletasks()
    print(root.winfo_reqwidth(),root.winfo_reqheight())
    apply=next(b for b in items if isinstance(b,tk.Button) and b.cget('text').startswith('应用'))
    box=next(b for b in items if isinstance(b,tk.Checkbutton))
    apply.invoke()
    box.invoke()
    apply.invoke()
    box.invoke()
    main.policy=lambda:(4,1)
    mb.askokcancel=lambda *a:False
    apply.invoke()
    root.destroy()
tk.Tk.mainloop=check
main.gui()
assert not errors,errors
assert [c['firewall'] for c in saved]==[True,False]
print('Apply PASS')

