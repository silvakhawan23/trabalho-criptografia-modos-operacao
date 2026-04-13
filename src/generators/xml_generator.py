from __future__ import annotations

from pathlib import Path
from src import config
from src.utils_io import ensure_parent_dir


def generate_xml_set(sizes: list[str]) -> None:
    out_dir = config.INPUT_DIR / "xml"
    out_dir.mkdir(parents=True, exist_ok=True)

    record = (
        "<record>"
        "<user><id>123</id><role>student</role></user>"
        "<items><item><k>alpha</k><v>1</v></item><item><k>beta</k><v>2</v></item></items>"
        "<flags><f>true</f><f>false</f><f>true</f><f>true</f></flags>"
        "</record>"
    ).encode("utf-8")

    for s in sizes:
        n = config.SIZES[s]
        path = out_dir / f"xml_{s}.xml"
        ensure_parent_dir(path)
        with open(path, "wb") as f:
            f.write(b"<root>")
            while f.tell() < n - len(b"</root>"):
                take = min(len(record), n - len(b"</root>") - f.tell())
                f.write(record[:take])
            f.write(b"</root>")
            f.truncate(n)
