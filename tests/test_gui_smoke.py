"""GUIの配線テスト。本物のtkinterの代わりに偽物を差し込むので、画面なしの環境でも動く。

見た目やレイアウトは確認できない。確認するのは「スキャンボタンを押したときの処理の流れ」と
「結果が表(Treeview)に載ること」。フォルダ監視・隔離室・YARAルールのタブは、まだ確認していない。
"""
import hashlib
import importlib
import sys
import tempfile
import types
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest import mock

from leukocyte.config import default_config
from leukocyte.core import Leukocyte

# 検知させるための、無害な目印。EICARをファイルに書くと、PCのウイルス対策ソフトが先に消してしまい、
# テストが失敗することがあるので使わない
BAD = b"leukocyte harmless test sample"
BAD_SHA = hashlib.sha256(BAD).hexdigest()


class _Widget:
    """どの部品の代わりにもなる偽物。config/configure の値は opts に残す。"""

    def __init__(self, *a, **k):
        self.opts = dict(k)

    def config(self, *a, **k):  # ttk.Style の configure("TButton", ...) も受け付ける
        self.opts.update(k)

    configure = config

    def __getattr__(self, name):  # pack, heading, tag_configure などは、何もしない
        return lambda *a, **k: None


class _Entry(_Widget):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.text = ""

    def insert(self, index, s):
        self.text = s if index == 0 and not self.text else self.text + s

    def delete(self, *a):
        self.text = ""

    def get(self):
        return self.text


class _Tree(_Widget):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.rows = {}

    def insert(self, parent, index, values=(), **k):
        key = f"I{len(self.rows)}"
        self.rows[key] = tuple(values)
        return key

    def delete(self, *items):
        for i in items:
            self.rows.pop(i, None)

    def get_children(self, *a):
        return tuple(self.rows)

    def selection(self):
        return ()


class _Tk(_Widget):
    """画面本体の偽物。after() で頼まれた処理は、ためておいて、pump() でまとめて動かす。"""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._queue = []

    def after(self, ms, fn=None, *args):
        if fn is not None:
            self._queue.append((fn, args))

    def pump(self):
        while self._queue:
            fn, args = self._queue.pop(0)
            fn(*args)

    def winfo_screenwidth(self):
        return 1920

    def winfo_screenheight(self):
        return 1080


def load_gui_with_fake_tk():
    msgs = []
    tk = types.ModuleType("tkinter")
    for n in ("LEFT", "RIGHT", "BOTH", "X", "Y", "END", "W", "BOTTOM", "DISABLED", "NORMAL"):
        setattr(tk, n, n.lower())
    tk.Tk = _Tk
    tk.Frame = tk.Label = tk.Text = tk.Listbox = _Widget
    ttk = types.ModuleType("tkinter.ttk")
    for n in ("Frame", "Label", "Button", "LabelFrame", "Notebook", "Progressbar", "Scrollbar", "Style"):
        setattr(ttk, n, _Widget)
    ttk.Entry, ttk.Treeview = _Entry, _Tree
    mb = types.ModuleType("tkinter.messagebox")
    for n in ("showerror", "showinfo", "showwarning"):
        setattr(mb, n, lambda title, msg, _n=n, **k: msgs.append((_n, msg)))
    mb.askyesno = lambda *a, **k: True
    fd = types.ModuleType("tkinter.filedialog")
    fd.askdirectory = fd.asksaveasfilename = lambda **k: ""
    fd.askopenfilenames = lambda **k: ()
    tk.ttk, tk.messagebox, tk.filedialog = ttk, mb, fd
    mods = {"tkinter": tk, "tkinter.ttk": ttk, "tkinter.messagebox": mb, "tkinter.filedialog": fd}
    sys.modules.pop("leukocyte.gui", None)
    with mock.patch.dict(sys.modules, mods):
        gui = importlib.import_module("leukocyte.gui")
    sys.modules.pop("leukocyte.gui", None)
    return gui, msgs


class GuiScanFlowTest(unittest.TestCase):
    def test_scan_flow(self):
        gui, msgs = load_gui_with_fake_tk()
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            cfg = default_config(base)
            cfg.signatures_path.parent.mkdir()
            cfg.signatures_path.write_text(BAD_SHA + "\n")
            cfg = replace(cfg, use_yara=False)
            target = base / "target"
            target.mkdir()
            (target / "bad.com").write_bytes(BAD)
            (target / "ok.txt").write_text("hi")

            # フォルダを消す前に、ログを閉じる
            with closing(Leukocyte(cfg)) as core, mock.patch.object(gui, "PLYER_AVAILABLE", False):  # 本物の通知を出さない
                app = gui.LeukocyteGUI(core)
                self.assertIn("抗原ハッシュ: 1 件", app.lbl_status.opts["text"])

                # 存在しないフォルダ: エラーを出して、スキャンは始めない
                app.ent_scan_path.delete(0, "end")
                app.ent_scan_path.insert(0, str(base / "nope"))
                app.start_scan()
                self.assertEqual(msgs[-1][0], "showerror")
                self.assertIsNone(app.scan_thread)

                # 本物のフォルダ: 検知した1件だけが、表に載る
                app.ent_scan_path.delete(0, "end")
                app.ent_scan_path.insert(0, str(target))
                app.start_scan()
                self.assertEqual(app.btn_start_scan.opts["state"], "disabled")  # スキャン中は、押せない
                app.scan_thread.join(10)
                self.assertFalse(app.scan_thread.is_alive())
                app.pump()

                self.assertEqual(len(app.tree_scan.rows), 1)
                row = next(iter(app.tree_scan.rows.values()))
                self.assertTrue(row[0].endswith("bad.com"))
                self.assertIn("hash", row[2])
                self.assertIn("検出 1 件", app.lbl_scan_info.opts["text"])
                self.assertEqual(app.btn_start_scan.opts["state"], "normal")
                self.assertEqual(app.btn_export_pdf.opts["state"], "normal")


if __name__ == "__main__":
    unittest.main()
