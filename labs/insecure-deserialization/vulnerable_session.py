#!/usr/bin/env python3
"""
❌ VULNERABLE deserialization — LAB ONLY. Pure Python 3 stdlib, offline, NON-WEAPONIZED.

INSECURE DESERIALIZATION. The app accepts a client-supplied, pickle-serialized session blob and
deserializes it with pickle.loads(). pickle can reconstruct arbitrary objects and invoke callables
during loading (via __reduce__), so an attacker-controlled blob can trigger code execution.

SAFETY: this lab does NOT ship or run a code-execution gadget. We demonstrate the *mechanism* with a
benign marker object whose __reduce__ records that it WOULD have run — proving the sink executes
attacker-chosen callables at load time, without doing anything harmful.

Backs ../../Insecure-Deserialization.md.  Run:  python3 vulnerable_session.py
"""
import pickle

# evidence of reduce-time execution, captured benignly (no shell, no payload)
_executed = {"ran": False}


class BenignGadget:
    """Models an attacker object. __reduce__ makes pickle call a benign function at load time."""
    def __reduce__(self):
        # In a real attack this callable would be something dangerous. Here it is a no-op marker.
        return (_mark, ("CANARY-7F3A-reduce-ran",))


def _mark(tag):
    _executed["ran"] = True
    _executed["tag"] = tag
    return tag


def load_session(blob):
    # BUG: deserializes untrusted input with pickle — executes callables chosen by the blob
    return pickle.loads(blob)


if __name__ == "__main__":
    # attacker crafts the (benign-marker) blob client-side
    attacker_blob = pickle.dumps(BenignGadget())
    print("[*] server deserializes the client-supplied session blob with pickle.loads()...")
    load_session(attacker_blob)
    print(f"    reduce-time callable executed? {_executed['ran']}  (marker={_executed.get('tag')})")
    print("\n[=] EVIDENCE: VERIFIED (lab) — pickle invoked an attacker-chosen callable during loading")
    print("    (benign marker CANARY-7F3A here). With a real gadget this is RCE. Never unpickle untrusted data.")
