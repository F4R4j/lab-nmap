from collections import defaultdict, Counter

WINDOW = 5
MIN_SYN = 100
MIN_SRC = 10


def summarize(events):
    bins = defaultdict(Counter)
    for t, src, dst, port in events:
        key = (int(t // WINDOW), dst, port)
        bins[key][src] += 1
    for (slot, dst, port), sources in sorted(bins.items()):
        count = sum(sources.values())
        unique = len(sources)
        if count >= MIN_SYN and unique >= MIN_SRC:
            label = 'DDoS_SUSPECT'
        elif count >= MIN_SYN:
            label = 'SYN_SURGE'
        else:
            label = 'BELOW_THRESHOLD'
        yield (slot * WINDOW, dst, port, count, unique, label)
