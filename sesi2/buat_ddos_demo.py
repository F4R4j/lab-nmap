from scapy.all import Ether, IP, TCP, wrpcap

# Semua paket hanya ditulis ke file, tidak dikirim.
packets = []
base = 1760000000


def record(t, src, sport):
    pkt = (Ether(src='02:00:00:00:00:01',
                 dst='02:00:00:00:00:02') /
           IP(src=src, dst='198.51.100.10') /
           TCP(sport=sport, dport=80, flags='S'))
    pkt.time = base + t
    packets.append(pkt)


# Jendela 1: delapan SYN, satu sumber.
for i in range(8):
    record(i * 0.1, '192.0.2.1', 20000 + i)
# Jendela 2: 120 SYN, dua belas sumber.
for i in range(120):
    record(10 + i * 0.02, f'192.0.2.{1 + i % 12}',
           21000 + i)
# Jendela 3: 120 SYN, satu sumber.
for i in range(120):
    record(20 + i * 0.02, '192.0.2.1', 22000 + i)

wrpcap('ddos_demo.pcap', packets)
print(f'Tersimpan {len(packets)} paket ke ddos_demo.pcap')
