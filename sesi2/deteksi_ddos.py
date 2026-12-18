import sys
import pyshark
from ddos_core import summarize

FILTER = 'ip && tcp.flags.syn == 1 && tcp.flags.ack == 0'
cap = pyshark.FileCapture(sys.argv[1],
                          display_filter=FILTER,
                          keep_packets=False)
try:
    events = ((float(p.sniff_timestamp), p.ip.src,
               p.ip.dst, int(p.tcp.dstport)) for p in cap)
    for start, dst, port, count, unique, label in summarize(events):
        print(f'{start} {dst}:{port} SYN={count} '
              f'IP={unique} [{label}]')
finally:
    cap.close()
