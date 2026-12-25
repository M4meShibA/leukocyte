import hashlib
import tempfile
import unittest
from pathlib import Path

from leukocyte.scanner import Detection, scan_dir, sha256_of
from leukocyte.signatures import load_hashes

# アンチウイルスの動作確認用に世界共通で使われる、無害なテスト文字列。
# ファイルに書くと、PCのウイルス対策ソフトが先に消すことがあるので、ハッシュの計算だけに使う
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
BAD = b"leukocyte harmless test sample"
DB = Path(__file__).resolve().parent.parent / "signatures" / "hashes.txt"


class ScannerTest(unittest.TestCase):
    def test_bundled_db_contains_eicar(self):
        db = load_hashes(DB)
        self.assertIn(hashlib.sha256(EICAR).hexdigest(), db)
        self.assertIn(hashlib.sha256(EICAR + b"\n").hexdigest(), db)  # 末尾に改行が付いたもの

    def test_detects_known_hash_and_ignores_clean(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "sub").mkdir()
            (root / "sub" / "bad.txt").write_bytes(BAD)
            (root / "hello.txt").write_text("こんにちは")
            hits = [r for r in scan_dir(root, {hashlib.sha256(BAD).hexdigest()}) if isinstance(r, Detection)]
            self.assertEqual([h.path.name for h in hits], ["bad.txt"])
            self.assertEqual(hits[0].sha256, sha256_of(root / "sub" / "bad.txt"))

    def test_bad_lines_in_db_are_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "h.txt"
            db.write_text("# comment\nnot-a-hash\n" + "a" * 64 + "\n")
            bad = []
            self.assertEqual(load_hashes(db, bad), {"a" * 64})
            self.assertEqual(bad, [2])  # コメント行は、読めない行に数えない

    def test_hash_with_name_after_comma(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "h.txt"
            db.write_text("A" * 64 + ", Some_Name\n" + "b" * 64 + ",x # memo\n")
            self.assertEqual(load_hashes(db), {"a" * 64, "b" * 64})

    def test_every_line_in_bundled_db_is_readable(self):
        bad = []
        self.assertEqual(len(load_hashes(DB, bad)), 4)
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
