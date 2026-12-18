import re
from urllib.parse import urlsplit, parse_qsl

RULES = {
    'SQL_UNION': r'\bunion\s+(?:all\s+)?select\b',
    'SQL_BOOL': r"['\"]\s*(?:or|and)\s+\d+\s*=\s*\d+",
}


def inspect_uri(uri):
    query = urlsplit(uri).query
    for name, value in parse_qsl(query, keep_blank_values=True):
        for rule, pattern in RULES.items():
            if re.search(pattern, value, re.IGNORECASE):
                yield rule, name
