"""既知の不正ファイルのハッシュ(抗原データベース)を読み込む。"""
from pathlib import Path

_HEX = set("0123456789abcdef")


def load_hashes(path: Path, bad_lines: list[int] | None = None) -> set[str]:
    """1行1ハッシュ(SHA-256)。「ハッシュ, 名前」の形でもよい。'#'以降はコメント。

    読めない行は飛ばす。bad_lines を渡すと、その行番号(1から)を追加する。
    """
    hashes: set[str] = set()
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        content = line.split("#", 1)[0].strip()
        if not content:
            continue  # 空行・コメントだけの行
        value = content.split(",", 1)[0].strip().lower()
        if len(value) == 64 and set(value) <= _HEX:
            hashes.add(value)
        elif bad_lines is not None:
            bad_lines.append(number)
    return hashes
