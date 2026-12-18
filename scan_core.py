class ScanDetector:
    def __init__(self, window=10, threshold=10):
        self.window = window
        self.threshold = threshold
        self.seen = {}

    def observe(self, t, src, dst, port):
        key = (src, dst)
        ports = self.seen.setdefault(key, {})

        # Buang port yang sudah di luar jendela waktu.
        for p in list(ports):
            if t - ports[p] > self.window:
                del ports[p]

        before = len(ports)
        ports[port] = t  # Port yang sama tidak menambah hitungan.
        after = len(ports)

        # Alert hanya ketika jumlah port melewati ambang.
        if before < self.threshold <= after:
            return sorted(ports)
        return None
