import sys
import pyshark
from sqli_core import inspect_uri

cap = pyshark.FileCapture(
    sys.argv[1], display_filter='ip && http.request',
    decode_as={'tcp.port==8000': 'http'},
    keep_packets=False)
total = alerts = 0
try:
    for pkt in cap:
        total += 1
        uri = getattr(pkt.http, 'request_uri', '')
        try:
            for rule, name in inspect_uri(uri):
                alerts += 1
                print(f'[SQLI_INDICATION] frame={pkt.number} '
                      f'src={pkt.ip.src} rule={rule} '
                      f'param={name[:50]!r}')
        except ValueError:
            print(f'[URI_INVALID] frame={pkt.number}')
finally:
    cap.close()
print(f'HTTP request: {total} | Rule match: {alerts}')
