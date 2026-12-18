from urllib.parse import urlencode
from urllib.request import urlopen

# Server lokal http.server tidak mempunyai database.
values = ['buku jaringan', "O'Connor", 'UNION SELECT',
          "' OR 1=1", 'kursus SQL']
for text in values:
    url = 'http://127.0.0.1:8000/?' + urlencode({'q': text})
    with urlopen(url, timeout=5) as response:
        print(response.status, text)
