"""用法: python tools/build_blacklist_seed.py <165 黑名單 CSV> <輸出 .txt>

輸出每行一個「網域」欄原值(去重、排序,不正規化;正規化由 App 匯入時統一做)。
"""
import csv
import sys


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    src, dst = sys.argv[1], sys.argv[2]
    domains = set()
    with open(src, encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
        idx = [h.strip() for h in header].index("網域")
        for row in reader:
            if idx < len(row) and row[idx].strip():
                domains.add(row[idx].strip())
    with open(dst, "wb") as out:
        out.write(("\n".join(sorted(domains)) + "\n").encode("utf-8"))
    print(f"{len(domains)} domains -> {dst}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
