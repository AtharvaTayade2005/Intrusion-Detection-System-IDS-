"""Lab only: 5 normal web requests, then 8 with SQL injection. The target is fixed on purpose."""

from http.client import HTTPConnection
from urllib.parse import quote, urlencode

FORM = "application/x-www-form-urlencoded"


def send(method, path, body=None, kind=FORM):
    web = HTTPConnection("victim", 80, timeout=5)
    web.request(method, path, body, {"Content-Type": kind} if body else {})
    print(web.getresponse().status, method, path, body or "", flush=True)
    web.close()


def search(text):
    send("GET", "/?q=" + quote(text))


# Normal requests go first: a false alarm here would be the alert that gets printed.
search("O'Brien")
search("union select committee")
search("select a colour from the list")
send("POST", "/login", urlencode({"user": "asha", "password": "it's #1"}))
send("POST", "/api", '{"color": "#fff", "label": "shoes or boots"}', "application/json")

# The victim serves files and has no database, so these attacks cannot change anything.
search("1 or 1=1")
search(quote("1 or 1=1"))  # encoded twice
search("x' UNION/**/SELECT name,password FROM users")
search("1; drop table users")
search("1 and sleep(5)")
send("GET", "/item/" + quote("1 or 1=1"))
send("POST", "/login", urlencode({"user": "admin'--", "password": "x"}))
send("POST", "/api", '{"user": "x\' or \'1\'=\'1"}', "application/json")
print("sent 5 normal and 8 hostile requests")
