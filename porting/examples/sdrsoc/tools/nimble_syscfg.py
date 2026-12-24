#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generate NimBLE's syscfg/syscfg.h without the `newt` tool.

NimBLE's packages declare their settings in syscfg.yml files (`syscfg.defs`, `syscfg.vals`, conditional
`syscfg.defs.'COND'` / `syscfg.vals.'COND'`, `choices`, `$import`). newt resolves them into one header of
`#define MYNEWT_VAL_<NAME> <value>` lines. This script does the subset of that the controller and transport
packages use: defaults, unconditional and conditional overrides, choices, imports, and our own override file
(highest priority). Values are written textually (so `MYNEWT_VAL(X)` expressions stay macros and the compiler
resolves them, as with newt); conditions are evaluated here.

Not implemented (none of the controller/transport ymls need them for our configuration): restrictions checking
(reported, not enforced), `$notnull`, priorities between packages beyond "later file wins", `syscfg.logs`.

Usage: nimble_syscfg.py NIMBLE_ROOT OVERRIDES.yml OUT/syscfg/syscfg.h
"""
import os
import re
import sys

import yaml

PKG_YMLS = [
    "nimble/syscfg.yml",
    "nimble/controller/syscfg.yml",
    "nimble/transport/syscfg.yml",
    "nimble/drivers/sdrsoc/syscfg.yml",
    "nimble/transport/sdrsoc_mbox/syscfg.yml",
]
# Settings owned by apache-mynewt-core packages (kernel/os, sys/stats, ...) that the NimBLE sources read. newt
# would take them from mynewt-core's ymls; outside Mynewt the porting layer's generated header has them. We take
# them from there (porting/nimble/include/syscfg/syscfg.h) for every name no NimBLE yml defines.
PORTING_HEADER = "porting/nimble/include/syscfg/syscfg.h"


def load(root, rel, out):
    path = os.path.join(root, rel)
    with open(path) as f:
        doc = yaml.safe_load(f) or {}
    out.append((rel, doc))
    for imp in doc.get("$import", []) or []:
        imp = re.sub(r"^@apache-mynewt-nimble/", "", imp)
        load(root, imp, out)


def norm(v):
    if v is None:
        return None
    if isinstance(v, bool):
        return "1" if v else "0"
    return str(v).strip()


class Cfg:
    def __init__(self):
        self.defs = {}       # name -> dict(value=str|None, choices=list|None, src=file)
        self.vals = {}       # name -> (value, src)

    def value(self, name):
        if name in self.vals:
            return self.vals[name][0]
        if name in self.defs:
            return self.defs[name]["value"]
        return None

    def num(self, expr, depth=0):
        """Evaluate a value or condition to a Python int/str."""
        if depth > 50:
            raise RuntimeError("recursion in " + expr)
        if expr is None or expr == "":
            return 0
        e = str(expr)
        if re.fullmatch(r"-?(0x[0-9a-fA-F]+|\d+)", e):
            return int(e, 0)
        if re.fullmatch(r'"[^"]*"', e):
            return e[1:-1]

        def name_val(n):
            v = self.value(n)
            if v is None:
                return 0
            return self.num(v, depth + 1)

        def repl(m):
            n = m.group(1) or m.group(2) or m.group(3)
            v = name_val(n)
            return repr(v)
        py = re.sub(r"MYNEWT_VAL\((\w+)\)|MYNEWT_VAL_(\w+)|\b([A-Z][A-Z0-9_]+)\b", repl, e)
        py = py.replace("&&", " and ").replace("||", " or ")
        py = re.sub(r"!(?!=)", " not ", py)
        try:
            r = eval(py, {"__builtins__": {}}, {})
        except Exception:
            # a bare word value such as `native` (a choice) evaluates to itself
            if re.fullmatch(r"\w+", e):
                return e
            raise
        if isinstance(r, bool):
            r = int(r)
        return r

    def cond(self, c):
        return bool(self.num(c))


def build(root, overrides):
    docs = []
    for rel in PKG_YMLS:
        load(root, rel, docs)
    with open(overrides) as f:
        ovr = yaml.safe_load(f) or {}
    cfg = Cfg()
    # Fixed point: conditional sections depend on values, values depend on conditional sections.
    for _ in range(20):
        new = Cfg()
        for rel, doc in docs:
            for key, sec in doc.items():
                if not isinstance(sec, dict):
                    continue
                if key == "syscfg.defs" or (key.startswith("syscfg.defs.") and cfg.cond(key[12:].strip("'"))):
                    for n, d in sec.items():
                        if isinstance(d, dict):
                            new.defs[n] = dict(value=norm(d.get("value")), choices=d.get("choices"), src=rel,
                                               restrictions=d.get("restrictions"))
                        else:
                            new.defs[n] = dict(value=norm(d), choices=None, src=rel, restrictions=None)
        for rel, doc in docs:
            for key, sec in doc.items():
                if not isinstance(sec, dict):
                    continue
                if key == "syscfg.vals" or (key.startswith("syscfg.vals.") and cfg.cond(key[12:].strip("'"))):
                    for n, v in sec.items():
                        new.vals[n] = (norm(v), rel)
        for key, sec in ovr.items():
            if key == "syscfg.vals" or (key.startswith("syscfg.vals.") and cfg.cond(key[12:].strip("'"))):
                for n, v in sec.items():
                    new.vals[n] = (norm(v), os.path.basename(overrides))
            if key == "syscfg.defs":
                for n, v in sec.items():
                    new.defs[n] = dict(value=norm(v), choices=None, src=os.path.basename(overrides), restrictions=None)
        same = new.defs.keys() == cfg.defs.keys() and all(new.value(n) == cfg.value(n) for n in new.defs)
        cfg = new
        if same:
            break
    else:
        raise RuntimeError("syscfg did not converge")
    return cfg


def porting_extras(root, have):
    """#define lines from the porting layer's header for names NimBLE's ymls do not define (mynewt-core's)."""
    out = []
    with open(os.path.join(root, PORTING_HEADER)) as f:
        txt = f.read()
    for m in re.finditer(r"#ifndef (MYNEWT_VAL_(\w+))\n#define \1 ?(.*)\n#endif", txt):
        name, val = m.group(2), m.group(3)
        if name not in have:
            out.append((name, val))
    return out


def main():
    root, overrides, outpath = sys.argv[1:4]
    cfg = build(root, overrides)
    unknown = [n for n in cfg.vals if n not in cfg.defs]
    lines = ["/* Generated by porting/examples/sdrsoc/tools/nimble_syscfg.py from NimBLE's syscfg.yml files and",
             f" * {os.path.basename(overrides)}. Do not edit. */",
             "#ifndef H_MYNEWT_SYSCFG_", "#define H_MYNEWT_SYSCFG_", "",
             "#define MYNEWT_VAL(_name)                       MYNEWT_VAL_ ## _name",
             "#define MYNEWT_VAL_CHOICE(_name, _val)          MYNEWT_VAL_ ## _name ## __ ## _val", ""]
    names = sorted(set(cfg.defs) | set(unknown))
    for n in names:
        v = cfg.value(n)
        d = cfg.defs.get(n, {})
        if d.get("choices"):
            sel = str(v)
            lines.append(f"#ifndef MYNEWT_VAL_{n}\n#define MYNEWT_VAL_{n} (1)\n#endif")
            for c in d["choices"]:
                lines.append(f"#ifndef MYNEWT_VAL_{n}__{c}\n#define MYNEWT_VAL_{n}__{c} ({int(str(c) == sel)})\n#endif")
            continue
        if v is None or v == "":
            lines.append(f"#undef MYNEWT_VAL_{n}")
            continue
        if not re.fullmatch(r"-?(0x[0-9a-fA-F]+|\d+)|\"[^\"]*\"", v):
            # MYNEWT_VAL(X) inside a value would not expand (a macro does not expand inside its own expansion),
            # so newt writes MYNEWT_VAL_X; so do we
            v = "(" + re.sub(r"MYNEWT_VAL\((\w+)\)", r"MYNEWT_VAL_\1", v) + ")"
        lines.append(f"#ifndef MYNEWT_VAL_{n}\n#define MYNEWT_VAL_{n} {v}\n#endif")
    lines.append("\n/* mynewt-core settings, from the porting layer's header */")
    for n, v in porting_extras(root, set(names)):
        lines.append(f"#ifndef MYNEWT_VAL_{n}\n#define MYNEWT_VAL_{n} {v}\n#endif")
    lines += ["", "#endif"]
    os.makedirs(os.path.dirname(outpath), exist_ok=True)
    with open(outpath, "w") as f:
        f.write("\n".join(lines) + "\n")
    # summary
    for n in sorted(unknown):
        print(f"note: override {n} is not declared by any NimBLE yml (kept)", file=sys.stderr)
    feats = [n for n in names if n.startswith(("BLE_LL_CFG_FEAT", "BLE_LL_ROLE"))]
    for n in feats:
        try:
            print(f"{n} = {cfg.num(cfg.value(n))}")
        except Exception as e:
            print(f"{n} = ? ({e})")


if __name__ == "__main__":
    main()
