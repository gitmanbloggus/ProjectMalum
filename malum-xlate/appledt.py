#!/usr/bin/env python3
"""Apple flattened DeviceTree blob parser/serializer (clean-room reconstruction).

Format (verified byte-for-byte against DeviceTree.vma2macosap.bin from
macOS 27.2.1/26B131, and matching the legacy writer in
malum-bmc/host/pack_pi5_netboot_xnu.py):

  node     := u32le n_properties, u32le n_children, property[n], node[n]
  property := name[32] NUL-padded, u32le length|flags, value padded to 4 bytes

Bit 31 of the length field marks an iBoot directive placeholder
(``syscfg/...`` / ``macaddr/...``). ``resolve_placeholders()`` resolves those
without a syscfg source, as darwin-vm's dt_fixup does: a directive carrying
a size becomes that many zero bytes, a directive without a size is removed.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

DIRECTIVE_FLAG = 0x80000000
_NAME_LEN = 32


@dataclass
class Property:
    name: str
    value: bytes
    flags: int = 0


class DeviceTree:
    def __init__(self, data: bytes) -> None:
        self.nodes: dict[str, dict[str, Property]] = {}
        self.children: dict[str, list[str]] = {}
        self._root = ""
        if data:
            data = bytes(data)
            name, end = self._parse_node(data, 0, "")
            if end != len(data):
                raise ValueError(f"trailing {len(data) - end} bytes after root node")
            self._root = "/" + name

    # -- parsing ---------------------------------------------------------

    @staticmethod
    def _cstr(raw: bytes) -> str:
        return raw.split(b"\x00", 1)[0].decode("latin1")

    def _parse_node(self, data: bytes, off: int, parent: str) -> tuple[str, int]:
        if off + 8 > len(data):
            raise ValueError(f"truncated node header at offset {off}")
        n_props, n_children = struct.unpack_from("<II", data, off)
        off += 8
        props: dict[str, Property] = {}
        for _ in range(n_props):
            if off + 36 > len(data):
                raise ValueError(f"truncated property at offset {off}")
            name = self._cstr(data[off:off + _NAME_LEN])
            len_flags, = struct.unpack_from("<I", data, off + _NAME_LEN)
            length = len_flags & 0x7FFFFFFF
            vstart = off + 36
            if vstart + length > len(data):
                raise ValueError(f"property {name!r} value overruns blob")
            value = bytes(data[vstart:vstart + length])
            if name in props:
                raise ValueError(f"duplicate property {name!r} at offset {off}")
            props[name] = Property(name, value, len_flags & DIRECTIVE_FLAG)
            off = vstart + ((length + 3) & ~3)
            if off > len(data):
                raise ValueError(f"property {name!r} padding overruns blob")
        node_name = self._cstr(props["name"].value) if "name" in props else ""
        if not node_name:
            raise ValueError("device-tree node without a name property")
        path = f"{parent}/{node_name}"
        if path in self.nodes:
            raise ValueError(f"duplicate device-tree path {path!r}")
        self.nodes[path] = props
        child_paths: list[str] = []
        for _ in range(n_children):
            child_name, off = self._parse_node(data, off, path)
            child_paths.append(f"{path}/{child_name}")
        self.children[path] = child_paths
        return node_name, off

    # -- placeholder resolution ------------------------------------------

    def resolve_placeholders(self) -> None:
        """Resolve bit-31 directive properties without a syscfg source.

        A directive alternative with a size (``.../0x20``, ``zeroes/0x20``,
        ``macaddr/...,syscfg/X/6``) becomes that many zero bytes with the
        flag cleared; a directive with no size is deleted, as when the
        syscfg key is missing on the host.
        """
        for props in self.nodes.values():
            for name, prop in list(props.items()):
                if not (prop.flags & DIRECTIVE_FLAG):
                    continue
                size: int | None = None
                for alt in prop.value.split(b"\x00", 1)[0].decode("latin1").split(","):
                    parts = alt.split("/")
                    if parts[0] == "zeroes" or len(parts) >= 3:
                        try:
                            size = int(parts[-1], 0)
                        except ValueError:
                            size = None
                            continue
                        break
                if size is None:
                    del props[name]
                else:
                    props[name] = Property(name, bytes(size), prop.flags & ~DIRECTIVE_FLAG)

    # -- mutation ----------------------------------------------------------

    def _node(self, path: str) -> dict[str, Property]:
        try:
            return self.nodes[path]
        except KeyError:
            raise KeyError(f"no such device-tree node: {path}") from None

    def set(self, path: str, name: str, value: bytes) -> None:
        node = self._node(path)
        if name not in node:
            raise KeyError(f"no such property: {path}:{name}")
        node[name] = Property(name, bytes(value), node[name].flags)

    def put(self, path: str, name: str, value: bytes) -> None:
        node = self._node(path)
        flags = node[name].flags if name in node else 0
        node[name] = Property(name, bytes(value), flags)

    def set_u32(self, path: str, name: str, value: int) -> None:
        if not 0 <= value <= 0xFFFFFFFF:
            raise ValueError(f"u32 out of range: {value}")
        self.set(path, name, struct.pack("<I", value))

    def put_u64(self, path: str, name: str, value: int) -> None:
        if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
            raise ValueError(f"u64 out of range: {value}")
        self.put(path, name, struct.pack("<Q", value))

    # -- serialization -----------------------------------------------------

    def serialize(self) -> bytes:
        if not self._root:
            raise ValueError("empty device tree")
        return self._encode(self._root)

    def _encode(self, path: str) -> bytes:
        node = self._node(path)
        kids = self.children.get(path, [])
        out = [struct.pack("<II", len(node), len(kids))]
        for key, prop in node.items():
            name_bytes = key.encode("latin1")
            if len(name_bytes) >= _NAME_LEN:
                raise ValueError(f"property name too long: {key!r}")
            value = bytes(prop.value)
            out.append(name_bytes.ljust(_NAME_LEN, b"\x00"))
            out.append(struct.pack("<I", len(value) | prop.flags))
            out.append(value.ljust((len(value) + 3) & ~3, b"\x00"))
        for kid in kids:
            out.append(self._encode(kid))
        return b"".join(out)
