# Lab: Unrestricted File Upload → Allow-List + Content-Sniff + No-Exec Fix

Backs **[File-Upload.md](../../File-Upload.md)**. The vulnerable handler trusts the client filename/
extension/MIME and stores the file under the web root with its original name, so a `.php` web shell lands
in an executable location. The fix uses an extension allow-list, content (magic-byte) validation, a
random server-chosen name, and no-execute storage outside the web root.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, **NON-WEAPONIZED**: nothing is executed — the lab detects
> that a dangerous file was *accepted* into an executable location. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_upload.py` | ❌ trusts client type; stores `shell.php` under the web root (executable) |
| `fixed_upload.py` | ✅ allow-list + magic-byte sniff + random name + no-exec storage |

```bash
python3 vulnerable_upload.py   # shell.php stored in an executable location
python3 fixed_upload.py        # shell rejected; genuine PNG accepted safely
```

**Then practise** against [`../vuln-app/`](../vuln-app/)'s `/upload` endpoint.

- **EVIDENCE:** VERIFIED in the lab (dangerous file accepted pre-fix; rejected post-fix). RCE impact
  **THEORETICAL** (nothing executed).
- **FACT:** defenses are layered — **allow-list extensions, verify content, rename server-side, store
  outside the web root / disable execution**. A client MIME/extension check alone is bypassable. Watch
  double extensions (`shell.php.png`), null bytes, and archive/zip-slip variants. CWE-434 by name; verify
  before a report.
