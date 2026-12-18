import sys
import pyshark

cap = pyshark.FileCapture(
    sys.argv[1], display_filter='ip && http.request',
    decode_as={'tcp.port==8000': 'http'},
    keep_packets=False)
alerts = total = 0
try:
    for pkt in cap:
        total += 1
        ua = getattr(pkt.http, 'user_agent', '')
        if 'nmap scripting engine' in ua.lower():
            alerts += 1
            print(f'[NSE_INDICATION] frame={pkt.number} '
                  f'{pkt.ip.src} -> {pkt.ip.dst}')
finally:
    cap.close()
print(f'HTTP request: {total} | Alert: {alerts}')
