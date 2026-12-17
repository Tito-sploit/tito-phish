"""A resolver double: tests run without touching the network."""

from __future__ import annotations

from titophish.dnsq import Answer, TYPE_A, TYPE_AAAA, TYPE_MX, TYPE_PTR, TYPE_TXT


class FakeResolver:
    def __init__(self, txt=None, a=None, mx=None, ptr=None):
        self.txt_records = {name.lower(): list(values) for name, values in (txt or {}).items()}
        self.a_records = {name.lower(): list(values) for name, values in (a or {}).items()}
        self.mx_records = {name.lower(): list(values) for name, values in (mx or {}).items()}
        self.ptr_records = {name.lower(): list(values) for name, values in (ptr or {}).items()}
        self.queries = []

    def query(self, name, qtype):
        key = name.lower().rstrip(".")
        self.queries.append((key, qtype))
        if qtype == TYPE_TXT:
            records = self.txt_records.get(key, [])
        elif qtype == TYPE_A:
            records = self.a_records.get(key, [])
        elif qtype == TYPE_AAAA:
            records = []
        elif qtype == TYPE_MX:
            records = [f"{pref} {host}" for pref, host in self.mx_records.get(key, [])]
        elif qtype == TYPE_PTR:
            records = self.ptr_records.get(key, [])
        else:
            records = []
        if not records:
            known = (key in self.txt_records or key in self.a_records
                     or key in self.mx_records or key in self.ptr_records)
            return Answer(name=name, qtype=qtype, rcode="NOERROR" if known else "NXDOMAIN")
        return Answer(name=name, qtype=qtype, records=list(records))

    def txt(self, name):
        return list(self.query(name, TYPE_TXT).records)

    def a(self, name):
        return list(self.query(name, TYPE_A).records)

    def aaaa(self, name):
        return []

    def mx(self, name):
        out = []
        for record in self.query(name, TYPE_MX).records:
            preference, _, host = record.partition(" ")
            out.append((int(preference), host))
        return sorted(out)

    def ptr(self, ip):
        return list(self.query(ip, TYPE_PTR).records)

    def addresses(self, name):
        return self.a(name)

    def exists(self, name):
        return bool(self.a(name))
