#!/usr/bin/env python3
"""Build compact country lookup files for FWM Security from DB-IP IP to Country Lite (CC BY 4.0).

Input:  dbip-country-ipv4.csv and dbip-country-ipv6.csv (start,end,CC) from @ip-location-db/dbip-country
Output: geo/dbip-v4.bin.gz and geo/dbip-v6.bin.gz
Record: v4 = start(4) end(4) cc(2); v6 = start(first 8 bytes) end(first 8 bytes) cc(2). Sorted, merged.
File:   magic 'FWG4' or 'FWG6' + uint32 big-endian record count + records.
"""
import csv, gzip, ipaddress, struct, sys, os

def build(src, ver, out):
    size = 4 if ver == 4 else 8
    rows = []
    with open(src, newline='') as f:
        for r in csv.reader(f):
            if len(r) < 3 or len(r[2]) != 2:
                continue
            a = ipaddress.ip_address(r[0]).packed[:size]
            b = ipaddress.ip_address(r[1]).packed[:size]
            rows.append((a, b, r[2].upper().encode()))
    rows.sort()
    merged = []
    for a, b, cc in rows:
        if merged:
            pa, pb, pc = merged[-1]
            if a <= pb:  # overlap after truncation: keep first country
                if b > pb and pc == cc:
                    merged[-1] = (pa, b, pc)
                continue
            if pc == cc and int.from_bytes(a, 'big') == int.from_bytes(pb, 'big') + 1:
                merged[-1] = (pa, b, pc)
                continue
        merged.append((a, b, cc))
    data = (b'FWG4' if ver == 4 else b'FWG6') + struct.pack('>I', len(merged)) + b''.join(a + b + c for a, b, c in merged)
    with open(out, 'wb') as fo, gzip.GzipFile(fileobj=fo, mode='wb', compresslevel=9, mtime=0) as g:
        g.write(data)
    print(out, len(rows), '->', len(merged), 'records', os.path.getsize(out), 'bytes')

if __name__ == '__main__':
    d = sys.argv[1] if len(sys.argv) > 1 else '.'
    o = sys.argv[2] if len(sys.argv) > 2 else 'geo'
    os.makedirs(o, exist_ok=True)
    build(os.path.join(d, 'dbip-country-ipv4.csv'), 4, os.path.join(o, 'dbip-v4.bin.gz'))
    build(os.path.join(d, 'dbip-country-ipv6.csv'), 6, os.path.join(o, 'dbip-v6.bin.gz'))
