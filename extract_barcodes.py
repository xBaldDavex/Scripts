import argparse
import io
import posixpath
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from zipfile import ZipFile

from openpyxl import load_workbook
from openpyxl.utils import get_column_letter
from openpyxl.utils.cell import coordinate_from_string, column_index_from_string
from PIL import Image

RID = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"


def find_columns(ws):
    """Find the columns by header; fall back to A and C with headers in row 1."""
    for row in ws.iter_rows(min_row=1, max_row=10):
        heads = {str(c.value).strip().lower(): c.column
                 for c in row if c.value is not None}
        if "sap number" in heads:
            return row[0].row, heads["sap number"], heads.get("barcode", 3)
    return 1, 1, 3


def sap_text(cell):
    """Return the SAP number as text, safe for a Windows file name."""
    value = cell.value
    if value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    text = str(value).strip()
    # Keep leading zeros that come from a format such as 00000000
    if isinstance(value, int) and re.fullmatch(r"0+", cell.number_format or ""):
        text = text.zfill(len(cell.number_format))
    return re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", text).rstrip(". ")


def centre_cell(ws, anchor):
    """Return the (row, column) under the centre of a floating image."""
    widths = {}
    for dim in ws.column_dimensions.values():
        if dim.min and dim.max:
            for i in range(dim.min, dim.max + 1):
                widths[i] = 0 if dim.hidden else dim.width

    def row_size(i):
        dim = ws.row_dimensions[i]
        if dim.hidden:
            return 0
        return (dim.height or ws.sheet_format.defaultRowHeight or 15) * 12700

    def col_size(i):
        width = widths.get(i, ws.sheet_format.defaultColWidth or 8.43)
        return (width * 7 + 5) * 9525 if width else 0

    def locate(start, start_off, end, end_off, length, size):
        if end is not None:
            length = sum(size(i) for i in range(start, end)) - start_off + end_off
        pos, i = start_off + length / 2, start
        while pos > size(i) and i < 1048576:
            pos -= size(i)
            i += 1
        return i

    a, b = anchor._from, getattr(anchor, "to", None)
    ext = getattr(anchor, "ext", None)
    row = locate(a.row + 1, a.rowOff, b.row + 1 if b else None,
                 b.rowOff if b else 0, ext.height if ext else 0, row_size)
    col = locate(a.col + 1, a.colOff, b.col + 1 if b else None,
                 b.colOff if b else 0, ext.width if ext else 0, col_size)
    return row, col


def in_cell_images(path, sheet_name):
    """Read images added with Excel's 'Place in Cell' option."""
    found = {}
    with ZipFile(path) as z:
        if "xl/richData/richValueRel.xml" not in z.namelist():
            return found

        def xml(name):
            return ET.fromstring(z.read(name))

        def rels(name):
            return {r.get("Id"): r.get("Target") for r in xml(name)}

        book_rels = rels("xl/_rels/workbook.xml.rels")
        rid = next(s.get(RID) for s in xml("xl/workbook.xml").findall(".//{*}sheet")
                   if s.get("name") == sheet_name)
        sheet = posixpath.normpath(posixpath.join("/xl", book_rels[rid])).lstrip("/")

        meta = xml("xl/metadata.xml")
        future = next(f for f in meta.findall("{*}futureMetadata")
                      if f.get("name") == "XLRICHVALUE")
        rv_index = [int(bk.find(".//{*}rvb").get("i"))
                    for bk in future.findall("{*}bk")]
        value_meta = [int(bk.find("{*}rc").get("v"))
                      for bk in meta.find("{*}valueMetadata").findall("{*}bk")]
        structures = [[k.get("n") for k in s.findall("{*}k")] for s in
                      xml("xl/richData/rdrichvaluestructure.xml").findall("{*}s")]
        rich = xml("xl/richData/rdrichvalue.xml").findall("{*}rv")
        rel_ids = [r.get(RID) for r in
                   xml("xl/richData/richValueRel.xml").findall("{*}rel")]
        targets = rels("xl/richData/_rels/richValueRel.xml.rels")

        for c in xml(sheet).findall(".//{*}c"):
            if not c.get("vm"):
                continue
            try:
                rv = rich[rv_index[value_meta[int(c.get("vm")) - 1]]]
                key = structures[int(rv.get("s"))].index("_rvRel:LocalImageIdentifier")
                target = targets[rel_ids[int(rv.findall("{*}v")[key].text)]]
            except (ValueError, IndexError, KeyError):
                continue  # Not a picture
            media = posixpath.normpath(
                posixpath.join("/xl/richData", target)).lstrip("/")
            letter, row = coordinate_from_string(c.get("r"))
            found.setdefault((row, column_index_from_string(letter)), []).append(
                z.read(media))
    return found


def save_jpg(data, dest):
    """Convert to JPG on a white background, keeping the bars sharp."""
    with Image.open(io.BytesIO(data)) as img:
        rgba = img.convert("RGBA")
        page = Image.new("RGB", rgba.size, "white")
        page.paste(rgba, mask=rgba.getchannel("A"))
        page.save(dest, "JPEG", quality=95, subsampling=0)


def main():
    p = argparse.ArgumentParser(description="Save barcode images by SAP Number")
    p.add_argument("xlsx")
    p.add_argument("-o", "--out", default="barcodes", help="output folder")
    p.add_argument("-s", "--sheet", help="sheet name (default: first sheet)")
    args = p.parse_args()

    wb = load_workbook(args.xlsx, data_only=True)
    ws = wb[args.sheet] if args.sheet else wb.worksheets[0]
    header, sap_col, bar_col = find_columns(ws)
    print(f"Sheet '{ws.title}': SAP Number = column {get_column_letter(sap_col)}, "
          f"Barcode = column {get_column_letter(bar_col)}")

    images = in_cell_images(args.xlsx, ws.title)
    for img in ws._images:
        if hasattr(img.anchor, "_from"):
            images.setdefault(centre_cell(ws, img.anchor), []).append(img._data())

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    used, saved, rows_done = set(), 0, set()

    for (row, col), blobs in sorted(images.items()):
        if col != bar_col or row <= header:
            continue
        sap = sap_text(ws.cell(row, sap_col))
        if not sap:
            print(f"Row {row}: image has no SAP Number, skipped")
            continue
        for data in blobs:
            name, n = sap, 2
            while name.lower() in used:
                name, n = f"{sap}_{n}", n + 1
            try:
                save_jpg(data, out / f"{name}.jpg")
            except Exception as e:
                print(f"Row {row} ({sap}): could not convert image: {e}")
                continue
            used.add(name.lower())
            rows_done.add(row)
            saved += 1

    for row in range(header + 1, ws.max_row + 1):
        sap = sap_text(ws.cell(row, sap_col))
        if sap and row not in rows_done:
            print(f"Row {row} ({sap}): no image saved")

    print(f"Saved {saved} image(s) to {out.resolve()}")


if __name__ == "__main__":
    main()
