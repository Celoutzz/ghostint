"""Grafo de relacionamentos do IOC.

Cada aresta vem de uma fonte (campo `sources`) e, quando a fonte informou, tem data. Nada é inventado:
a única aresta derivada localmente é URL -> host, e ela é marcada como 'análise local'.
"""
from collections import deque
from urllib.parse import urlparse

from .ioc import IOC
from .providers.base import _node

MAX_NODES = 60
LOCAL = "análise local"


def _id(n: dict) -> str:
    return f"{n['type']}:{n['value']}"


def build(ioc: IOC, results: list, score: dict) -> dict:
    root = _node((ioc.type, ioc.value))
    nodes = {_id(root): {**root, "id": _id(root), "root": True, "score": score.get("score"), "level": score.get("level")}}
    edges = {}  # (a, b, label) -> edge

    def add(a, b, label, source, date=None):
        for n in (a, b):
            nodes.setdefault(_id(n), {**n, "id": _id(n), "root": False})
        k = (_id(a), _id(b), label)
        e = edges.setdefault(k, {"a": k[0], "b": k[1], "label": label, "sources": [], "date": None})
        if source not in e["sources"]:
            e["sources"].append(source)
        if date and (e["date"] is None or date > e["date"]):
            e["date"] = date

    if ioc.type == "url" and ioc.host:
        try:
            from ipaddress import ip_address
            ip_address(ioc.host.strip("[]"))
            t = "ip"
        except ValueError:
            t = "domain"
        add(root, _node((t, ioc.host.strip("[]"))), "hospedado em", LOCAL)

    for r in results:
        if r.status != "ok":
            continue
        for x in r.relations or []:
            add(x["a"], x["b"], x["label"], x["source"], x.get("date"))

    # limita o tamanho: mantém primeiro quem está mais perto da raiz (BFS)
    adj = {}
    for e in edges.values():
        adj.setdefault(e["a"], []).append(e["b"])
        adj.setdefault(e["b"], []).append(e["a"])
    order, seen, dq = [], {_id(root)}, deque([_id(root)])
    while dq:
        cur = dq.popleft()
        order.append(cur)
        for nx in adj.get(cur, []):
            if nx not in seen:
                seen.add(nx)
                dq.append(nx)
    order += [i for i in nodes if i not in seen]
    keep = set(order[:MAX_NODES])
    truncated = len(nodes) - len(keep)
    out_edges = [e for e in edges.values() if e["a"] in keep and e["b"] in keep]
    deg = {}
    for e in out_edges:
        deg[e["a"]] = deg.get(e["a"], 0) + 1
        deg[e["b"]] = deg.get(e["b"], 0) + 1
    out_nodes = [{**nodes[i], "degree": deg.get(i, 0)} for i in order if i in keep]
    return {"nodes": out_nodes, "edges": out_edges, "truncated": truncated, "root": _id(root)}
