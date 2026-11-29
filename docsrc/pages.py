# -*- coding: utf-8 -*-
"""从渲染出的 PDF 中提取每个标题所在的页码：python pages.py <pdf> <docid> <out.json>"""
import json
import re
import sys

import fitz  # PyMuPDF

from tocdata import ENTRIES


def norm(s):
    return re.sub(r"\s+", " ", s or "").strip()


def pattern(title):
    return "".join(r"\s*" if ch == " " else re.escape(ch) for ch in title)


def main():
    pdf, doc_id, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    doc = fitz.open(pdf)
    texts = [norm(doc[i].get_text()) for i in range(doc.page_count)]
    entries = ENTRIES[doc_id]

    result = {}
    cursor = 2                      # 跳过封面与目录页
    for _level, title in entries:
        pat = re.compile(pattern(title))
        found = None
        for i in range(cursor, len(texts)):
            if pat.search(texts[i]):
                found = i + 1       # 页码从 1 开始（封面为第 1 页）
                cursor = i
                break
        result[title] = found
        if found is None:
            print("WARN 未找到标题：", title, file=sys.stderr)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, ensure_ascii=False, indent=1)
    total = len(entries)
    ok = sum(1 for v in result.values() if v)
    print(f"pages: {ok}/{total} 个标题已定位，总页数 {doc.page_count}")


if __name__ == "__main__":
    main()
