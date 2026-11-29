# -*- coding: utf-8 -*-
"""统一入口：python make_doc.py <1|2|3> [pages.json]

pages.json 为 {"标题": 页码}，由 pages.py 从 PDF 中提取；缺省时目录中的页码留空
（第一遍用于确定页码，第二遍带页码重新生成，版面行数不变）。
"""
import importlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

MODULES = {1: "doc1_requirements", 2: "doc2_architecture", 3: "doc3_testing"}
OUTPUTS = {
    1: "NetDPI-1.0-requirements.docx",
    2: "NetDPI-1.0-architecture.docx",
    3: "NetDPI-1.0-test-report.docx",
}


def main():
    doc_id = int(sys.argv[1])
    pages = None
    if len(sys.argv) > 2 and os.path.exists(sys.argv[2]):
        with open(sys.argv[2], encoding="utf-8") as fh:
            pages = json.load(fh)
    mod = importlib.import_module(MODULES[doc_id])
    out = os.path.join(HERE, "..", "docs", OUTPUTS[doc_id])
    mod.build(pages, out)
    print("saved:", os.path.abspath(out))


if __name__ == "__main__":
    main()
