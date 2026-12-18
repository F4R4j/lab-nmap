# lab-nmap — Deteksi Ancaman Jaringan dengan TShark & Python

Kumpulan skrip praktikum mata kuliah **Network and Cyber Security** untuk modul
*"Deteksi Ancaman Jaringan dengan TShark dan Python"*. Semua skrip membaca lalu
lintas jaringan (dari file `.pcapng`/`.pcap` atau tangkapan langsung) memakai
[PyShark](https://github.com/KimiNewt/pyshark) — pembungkus Python untuk TShark —
lalu mendeteksi pola serangan.

> **Catatan keamanan:** seluruh skrip di sini bersifat **defensif/analisis**
> (membaca paket dan mendeteksi pola). Skrip pembuat demo hanya *menulis* paket
> ke file, tidak pernah mengirimnya ke jaringan. Gunakan hanya di lab milik
> sendiri atau lingkungan yang kamu izinkan.

## Prasyarat

- **Python 3.10+** (dikembangkan di Python 3.12)
- **Wireshark / TShark** terpasang dan ada di PATH (PyShark memanggil `tshark`)
- Paket Python:
  ```bash
  pip install pyshark scapy
  ```
- Untuk tangkapan langsung di Windows: jalankan sebagai Administrator dan,
  untuk loopback, gunakan interface `\Device\NPF_Loopback` (atau Npcap "Adapter
  for loopback traffic capture").

## Struktur

```
lab-nmap/
├── baca_paket.py      # contoh dasar membaca 10 paket pertama dari pcap
├── deteksi.py         # Sesi 1: detektor port scan (file atau live)
├── scan_core.py       # logika inti sliding-window untuk port scan
└── sesi2/
    ├── ddos_core.py       # logika klasifikasi lonjakan SYN / DDoS
    ├── deteksi_ddos.py    # jalankan detektor DDoS atas sebuah pcap
    ├── buat_ddos_demo.py  # buat pcap demo (hanya menulis file, tidak mengirim)
    ├── deteksi_nse.py     # deteksi jejak Nmap Scripting Engine di HTTP
    ├── sqli_core.py       # aturan regex untuk indikasi SQL injection
    ├── deteksi_sqli.py    # jalankan detektor SQLi atas sebuah pcap
    └── uji_web.py         # kirim beberapa query uji ke server lokal
```

## Sesi 1 — Deteksi Port Scan

`scan_core.py` memakai *sliding window*: untuk tiap pasangan (sumber → tujuan)
ia menghitung berapa **port unik** yang disentuh dalam jendela waktu tertentu.
Alert muncul begitu jumlah port unik melewati ambang.

- Jendela: `window=10` detik, ambang: `threshold=10` port unik (bisa diubah di
  konstruktor `ScanDetector`).
- `deteksi.py` menyaring hanya paket SYN tanpa ACK
  (`tcp.flags.syn == 1 && tcp.flags.ack == 0`).

Jalankan atas file pcap:
```bash
python deteksi.py --file scan.pcapng
```

Pantau langsung dari sebuah interface:
```bash
python deteksi.py --interface "\Device\NPF_Loopback"
```

Keluaran diakhiri ringkasan, misalnya `Total SYN: 21 | Alert: 1`.

Contoh baca mentah (10 paket pertama):
```bash
python baca_paket.py      # membaca file scan.pcapng di folder yang sama
```

## Sesi 2 — NSE, DDoS, dan SQL Injection

Jalankan skrip dari dalam folder `sesi2/` agar `import` modul inti berhasil:
```bash
cd sesi2
```

### 1. Lonjakan SYN / DDoS (`deteksi_ddos.py` + `ddos_core.py`)

Mengelompokkan paket SYN per jendela 5 detik, lalu memberi label:
- `DDoS_SUSPECT` — ≥100 SYN **dan** ≥10 IP sumber berbeda
- `SYN_SURGE`    — ≥100 SYN dari sedikit sumber
- `BELOW_THRESHOLD` — di bawah ambang

Buat pcap demo lalu deteksi:
```bash
python buat_ddos_demo.py        # menghasilkan ddos_demo.pcap (tidak mengirim paket)
python deteksi_ddos.py ddos_demo.pcap
```

### 2. Jejak Nmap Scripting Engine (`deteksi_nse.py`)

Memeriksa HTTP request; menandai `[NSE_INDICATION]` bila `User-Agent`
mengandung "Nmap Scripting Engine" (port 8000 di-decode sebagai HTTP).
```bash
python deteksi_nse.py tangkapan.pcapng
```

### 3. Indikasi SQL Injection (`deteksi_sqli.py` + `sqli_core.py`)

Memeriksa nilai parameter query pada URI HTTP dengan aturan regex:
- `SQL_UNION` — pola `UNION [ALL] SELECT`
- `SQL_BOOL`  — pola `' OR 1=1` / `" AND 1=1`
```bash
python deteksi_sqli.py tangkapan.pcapng
```

`uji_web.py` mengirim beberapa string uji (termasuk payload berbahaya tiruan) ke
server lokal `http://127.0.0.1:8000` untuk menghasilkan trafik yang bisa
ditangkap dan diuji — bukan untuk menyerang sistem nyata:
```bash
python -m http.server 8000      # terminal lain, sebagai target lokal
python uji_web.py
```

## Lisensi / penggunaan

Dibuat untuk tujuan pembelajaran mata kuliah. Gunakan secara etis dan hanya pada
sistem yang kamu miliki atau yang mengizinkanmu mengujinya.
