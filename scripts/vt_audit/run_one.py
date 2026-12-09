#!/usr/bin/env python3
"""
Emulate one sample with speakeasy and save: report.json, memory regions that are not system DLLs
(heap and stack included, which --snapshot-memory-regions leaves out), and the API fallback log.

usage: run_one.py <sample> <outdir>      (SE_CHILDREN=0 disables child-process emulation)
"""

import json
import logging
import os
import re
import shutil
import sys
import traceback

import speakeasy

MAX_REGION = 64 * 1024 * 1024

CONFIG = {
    "max_run_time": 30,
    "max_total_time": 120,
    "max_api_calls": 20000,
    "keep_memory_on_free": True,
    "analysis": {"strings": False, "memory_tracing": False, "coverage": False},
}


# speakeasy >= 2.0 (mandiant/speakeasy master) has a nested, strict config schema
CONFIG_V2 = {
    "limits": {"per_run_time": 30, "total_time": 120, "api_calls": 20000},
    "memory": {"accesses": False, "strings": False, "freed_regions": True, "final_contents": False},
    "code": {"coverage": False},
    "runs": {"exports": True, "children": os.environ.get("SE_CHILDREN", "1") == "1"},
}


def is_v2():
    try:
        import speakeasy.config as c

        return "limits" in getattr(c.SpeakeasyConfig, "model_fields", {})
    except Exception:
        return False


class FallbackLog(logging.Handler):
    """
    Record the calls that ran from a signature, through the stub, or were unsupported.

    A call runs from a signature when it has no handler, and through the four-argument stub when
    it has no handler and no signature.
    """

    PAT = re.compile(r"no handler for (\S+?);|Unsupported API: (\S+)|Stubbed unknown API (\S+)")

    def __init__(self):
        super().__init__(logging.DEBUG)
        self.no_handler = {}
        self.unsupported = {}
        self.stubbed = {}

    def emit(self, record):
        try:
            msg = record.getMessage()
        except Exception:
            return
        m = self.PAT.search(msg)
        if not m:
            return
        if m.group(1):
            self.no_handler[m.group(1)] = self.no_handler.get(m.group(1), 0) + 1
        elif m.group(2):
            self.unsupported[m.group(2)] = self.unsupported.get(m.group(2), 0) + 1
        else:
            self.stubbed[m.group(3)] = self.stubbed.get(m.group(3), 0) + 1


def staged_input(sample, outdir):
    """
    Copy the sample to <outdir>/input/<name>.<ext>. Samples are stored by bare sha256, but speakeasy
    keeps the input's file name as the emulated image path, and programs that look for the '.' in
    GetModuleFileName (MFC, Delphi) crash without an extension (upstream declined to add one, fork #60).
    Loading from a directory of its own also stops speakeasy from mounting every other sample of the batch.
    """
    name = os.path.basename(sample)
    if not os.path.splitext(name)[1]:
        ext = ".exe"
        try:
            import pefile

            pe = pefile.PE(sample, fast_load=True)
            if pe.FILE_HEADER.Characteristics & 0x2000:
                ext = ".dll"
            elif pe.OPTIONAL_HEADER.Subsystem == 1:
                ext = ".sys"
        except Exception:
            pass
        name += ext
    indir = os.path.join(outdir, "input")
    os.makedirs(indir, exist_ok=True)
    dst = os.path.join(indir, name)
    if not os.path.exists(dst):
        shutil.copyfile(sample, dst)
        os.chmod(dst, 0o400)
    return dst


def main():
    sample, outdir = sys.argv[1], sys.argv[2]
    os.makedirs(os.path.join(outdir, "regions"), exist_ok=True)
    fb = FallbackLog()
    root = logging.getLogger("speakeasy")
    root.setLevel(logging.DEBUG)
    root.addHandler(fb)
    root.propagate = False

    status = {"sample": sample, "harness_error": None}
    dyn = []
    image_base = None
    v2 = is_v2()
    status["speakeasy_api"] = 2 if v2 else 1
    se = speakeasy.Speakeasy(config=CONFIG_V2 if v2 else CONFIG)
    try:
        se.add_dyn_code_hook(lambda emu, region: dyn.append(getattr(region, "tag", str(region))))
        staged = staged_input(sample, outdir)
        status["staged_input"] = staged
        module = se.load_module(staged)
        image_base = module.base
        status["image_base"] = hex(module.base)
        if v2:
            se.run_module(module)
        else:
            se.run_module(module, all_entrypoints=True, emulate_children=os.environ.get("SE_CHILDREN", "1") == "1")
    except Exception as e:
        status["harness_error"] = f"{type(e).__name__}: {e}"
        status["harness_traceback"] = traceback.format_exc()[-3000:]

    try:
        with open(os.path.join(outdir, "report.json"), "w") as f:
            f.write(se.get_json_report())
    except Exception as e:
        status["report_error"] = f"{type(e).__name__}: {e}"

    regions = []
    skipped = []
    try:
        # select maps before reading them: get_memory_dumps() reads every map, also the decoy DLLs
        # and maps larger than MAX_REGION that are not kept
        for mm in se.get_mem_maps():
            tag = mm.tag or "untagged"
            base, size, is_free = mm.base, mm.size, mm.free
            # system DLLs are speakeasy's own decoys; the sample image itself is kept
            if tag.startswith("emu.module.") and base != image_base:
                continue
            if size > MAX_REGION:
                skipped.append({"tag": tag, "base": hex(base), "size": size})
                continue
            try:
                data = se.mem_read(base, size)
            except Exception:
                continue
            if not data.strip(b"\x00"):
                continue
            fn = f"{base:016x}_{re.sub(r'[^A-Za-z0-9_.-]', '_', tag)[:80]}.bin"
            with open(os.path.join(outdir, "regions", fn), "wb") as f:
                f.write(data)
            regions.append({"file": fn, "tag": tag, "base": hex(base), "size": size, "free": is_free})
    except Exception as e:
        status["dump_error"] = f"{type(e).__name__}: {e}"

    status["regions"] = regions
    status["regions_too_large"] = skipped
    status["dyn_code_hooks"] = dyn
    status["no_handler"] = fb.no_handler
    status["unsupported"] = fb.unsupported
    status["stubbed"] = fb.stubbed
    with open(os.path.join(outdir, "harness.json"), "w") as f:
        json.dump(status, f, indent=1)
    try:
        se.shutdown()
    except Exception:
        pass


if __name__ == "__main__":
    main()
