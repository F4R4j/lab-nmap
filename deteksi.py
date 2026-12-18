import argparse
import pyshark
from datetime import datetime, timezone
from scan_core import ScanDetector

FILTER = 'ip && tcp.flags.syn == 1 && tcp.flags.ack == 0'


def monitor(packets):
    detector = ScanDetector(window=10, threshold=10)
    total = alerts = 0
    for pkt in packets:
        t = float(pkt.sniff_timestamp)
        src, dst = pkt.ip.src, pkt.ip.dst
        port = int(pkt.tcp.dstport)
        total += 1
        ports = detector.observe(t, src, dst, port)
        if ports is not None:
            alerts += 1
            utc = datetime.fromtimestamp(t, timezone.utc)
            print(f'[ALERT] {utc.isoformat()} {src} -> {dst}')
            print(f'Port unik: {len(ports)} | {ports}', flush=True)
    print(f'Total SYN: {total} | Alert: {alerts}')


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--file')
    mode.add_argument('--interface')
    args = parser.parse_args()
    if args.file:
        cap = pyshark.FileCapture(args.file, keep_packets=False,
                                  display_filter=FILTER)
        packets = cap
    else:
        cap = pyshark.LiveCapture(interface=args.interface,
                                  bpf_filter='tcp',
                                  display_filter=FILTER)
        packets = cap.sniff_continuously()
    try:
        monitor(packets)
    except KeyboardInterrupt:
        print('\nPemantauan dihentikan.')
    finally:
        cap.close()


if __name__ == '__main__':
    main()
