"""Binary (bitwise) trie for CIDR prefix matching - longest-prefix match in O(prefix length)."""
from __future__ import annotations

import ipaddress
from typing import Optional


class _Node:
    __slots__ = ("children", "label")

    def __init__(self) -> None:
        self.children: list[Optional[_Node]] = [None, None]
        self.label: Optional[str] = None


class CidrTrie:
    def __init__(self) -> None:
        self._roots = {4: _Node(), 6: _Node()}

    def insert(self, cidr: str, label: str) -> None:
        net = ipaddress.ip_network(cidr, strict=False)
        bits, value = net.max_prefixlen, int(net.network_address)
        node = self._roots[net.version]
        for i in range(net.prefixlen):
            bit = (value >> (bits - 1 - i)) & 1
            if node.children[bit] is None:
                node.children[bit] = _Node()
            node = node.children[bit]
        node.label = label

    def lookup(self, ip: str) -> Optional[str]:
        """Label of the longest matching prefix, or None."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        bits, value = addr.max_prefixlen, int(addr)
        node, best = self._roots[addr.version], None
        if node.label:
            best = node.label
        for i in range(bits):
            node = node.children[(value >> (bits - 1 - i)) & 1]
            if node is None:
                break
            if node.label:
                best = node.label
        return best

    @classmethod
    def default(cls) -> "CidrTrie":
        t = cls()
        for cidr, label in [
            ("10.0.0.0/8", "Private 10/8"),
            ("172.16.0.0/12", "Private 172.16/12"),
            ("192.168.0.0/16", "Private 192.168/16"),
            ("127.0.0.0/8", "Loopback"),
            ("169.254.0.0/16", "Link-local"),
            ("224.0.0.0/4", "Multicast"),
            ("255.255.255.255/32", "Broadcast"),
            ("::1/128", "Loopback"),
            ("fe80::/10", "Link-local"),
            ("fc00::/7", "Private (ULA)"),
            ("ff00::/8", "Multicast"),
        ]:
            t.insert(cidr, label)
        return t

    def classify(self, ip: str) -> str:
        return self.lookup(ip) or "Public"
