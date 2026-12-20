"""Import a local HWiNFO64 sensor log. Select one CPU package wattage column only."""
from datetime import datetime, timezone, timedelta
import csv
import io
import re
from .analysis import check, integrate


def parse(path,day_first=True,offset=None):
    raw = path.read_bytes()
    if raw[:2] in (b"\xff\xfe",b"\xfe\xff"):
        text = raw.decode("utf-16")
    else:
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw.decode("cp1252",errors="replace")
    header = text.splitlines()[0]
    delimiter = max((",",";","\t"),key=lambda s:header.count(s))
    rows = csv.reader(io.StringIO(text),delimiter=delimiter)
    names = [s.strip() for s in next(rows)]
    check([s.lower() for s in names[:2]]==["date","time"],"Use the English HWiNFO date/time sensor CSV")
    columns = [i for i,s in enumerate(names) if s.lower()=="cpu package power [w]"]
    check(len(columns)==1,"Select exactly one CPU Package Power [W] column. No totals or cores.")
    pos = columns[0]
    fmt = "%d-%m-%Y" if day_first else "%m-%d-%Y"
    zone = timezone(timedelta(minutes=offset)) if offset is not None else None
    data = []
    for row in rows:
        if not row or row[0].strip().lower() in ("date","") or not row[0].strip()[0].isdigit():
            continue
        date = re.sub(r"[/.\s]+","-",row[0].strip())
        pattern = "%Y-%m-%d" if len(date.split("-")[0])==4 else fmt
        stamp = row[1].strip().replace(",",".")
        t = datetime.strptime(date+" "+stamp,pattern+" %H:%M:%S"+(".%f" if "." in stamp else ""))
        value = row[pos].strip().replace(",",".")
        data.append((t.replace(tzinfo=zone).timestamp(),float(value)))
    check(len(data)>2 and all(b[0]>a[0] for a,b in zip(data,data[1:])),"Invalid sampling times")
    return data


def energy(samples,window):
    start,stop = window["utc_start"],window["utc_end"]
    check(abs(stop-start-window["monotonic_seconds"])<.5,"Clock change during investigation")
    return integrate(samples,start,stop,max_gap=3.)
