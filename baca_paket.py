import pyshark

cap = pyshark.FileCapture('scan.pcapng',
                          display_filter='ip && tcp',
                          keep_packets=False)
try:
    for i, pkt in enumerate(cap, start=1):
        print(pkt.sniff_time, pkt.ip.src, '->', pkt.ip.dst,
              'port:', pkt.tcp.dstport,
              'SYN:', pkt.tcp.flags_syn,
              'ACK:', pkt.tcp.flags_ack)
        if i >= 10:
            break
finally:
    cap.close()
