<div align="center">

# 🛡️ AppSec From The Trenches
### Pentest Tools & Methodology Reference

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Dheeraj%20Kumar%20Jayaswal-0077B5?style=for-the-badge&logo=linkedin&logoColor=white)](https://linkedin.com/in/dheerajkumarjayaswal)
[![Location](https://img.shields.io/badge/Location-Dublin%2C%20Ireland-FF6B6B?style=for-the-badge&logo=googlemaps&logoColor=white)](https://github.com/dheeraj-jayaswal)
[![Experience](https://img.shields.io/badge/Experience-16%2B%20Years%20IT-2ECC71?style=for-the-badge)](https://linkedin.com/in/dheerajkumarjayaswal)
[![Cert](https://img.shields.io/badge/CEH--EC--Council%20Certified-darkgreen?style=for-the-badge)](https://linkedin.com/in/dheerajkumarjayaswal)

</div>

---

## 📌 What This Repository Actually Is

This repo is my **practical tools and methodology reference** — how I actually use the tools that show up in every enterprise engagement, plus the overarching testing methodology that ties them together. It's the repo I use myself as a quick-reference during an engagement, not a theory guide.

It also includes a set of **short vulnerability quick-reference notes** — but for the full, in-depth write-ups on *why* each vulnerability class exists and how it plays out across different industries, those live in my other repos (see below). This repo's job is tools and workflow; the deep dives live elsewhere.

---

---


## 🧭 How This Fits With My Other Repos

| Repository | What's in it |
|---|---|
| **[AppSec-From-The-Trenches](https://github.com/dheeraj-jayaswal/AppSec-From-The-Trenches)** *(this repo)* | Pentest tools & methodology reference — how I actually use Burp Suite, Nmap, Metasploit, Hydra, Hashcat, and more, plus my WAPT methodology |
| [AI-LLM-From-The-Trenches](https://github.com/dheeraj-jayaswal/AI-LLM-From-The-Trenches) | LLM & agentic-AI security series — OWASP LLM/ASI risks (prompt injection, tool-abuse, RAG poisoning, the lethal trifecta) with runnable offline labs, a run_all harness, and CI |
| [Cloud-From-The-Trenches](https://github.com/dheeraj-jayaswal/Cloud-From-The-Trenches) | Cloud security series — IAM privilege-escalation, SSRF-to-metadata, Kubernetes/registry, cross-account trust, IaC & governance — with runnable offline labs and an optional LocalStack tier |
| [Mobile-From-The-Trenches](https://github.com/dheeraj-jayaswal/Mobile-From-The-Trenches) | Mobile (Android/iOS) security series — storage, pinning, IPC, biometrics, reversing, deep-links, overlays, backup/sync — with runnable offline labs and an optional MobSF/Frida tier |
| [From-Dev-To-Attacker](https://github.com/dheeraj-jayaswal/From-Dev-To-Attacker) | My flagship field journal — 67 original write-ups on vulnerability patterns, written from a developer's lens, with enterprise domain-impact framing across Income Tax, Banking, Retail, E-commerce, Freight Logistics, and Education |
| [CICD-Goat-Vapt-Writeup](https://github.com/dheeraj-jayaswal/CICD-Goat-Vapt-Writeup) | Full VAPT writeup against OWASP CICD-Goat — 16 findings including CVE-2024-23897, mapped to the OWASP Top 10 CI/CD Security Risks, with PoCs and interview-ready summaries |
| [Pentest-Engagement-Playbook](https://github.com/dheeraj-jayaswal/Pentest-Engagement-Playbook) | Consultant-grade scoping, ROE, severity rationale, and executive reporting templates — the client-facing operational playbook behind an engagement |
| [From-Pentester-To-Red-Teamer](https://github.com/dheeraj-jayaswal/From-Pentester-To-Red-Teamer) | My structured 24-month roadmap for transitioning from Web/API pentesting into Red Teaming — phases, labs, certifications, and progress tracked openly as I work through it |
| [API-From-The-Trenches](https://github.com/dheeraj-jayaswal/API-From-The-Trenches) | Deep-dive API security series — OWASP API Top 10 coverage, BOLA, JWT attacks, GraphQL testing, full methodology |
| [Bug-Bounty-Hunting-Companion](https://github.com/dheeraj-jayaswal/Bug-Bounty-Hunting-Companion) | Real, publicly-disclosed bug bounty reports broken into reproducible checklists |
| [DarkWeb-From-The-Trenches](https://github.com/dheeraj-jayaswal/DarkWeb-From-The-Trenches) | Threat intelligence & dark web OSINT methodology — credential leak monitoring, ransomware tracking, pre-engagement TI |
| [.pcap-Arsenal](https://github.com/dheeraj-jayaswal/.pcap-Arsenal) | Packet captures organized by protocol, for Web/API/Network-layer analysis and learning |
| [From-Zero-To-CVE](https://github.com/dheeraj-jayaswal/From-Zero-To-CVE) | My end-to-end playbook for taking a vulnerability from discovery to a published CVE with verified credit — CNA routing, responsible disclosure, GHSA/VulDB/MITRE CNA-LR submission walkthroughs, honest FACT/EVIDENCE grading, and copy-paste templates |

---


## 🛠️ Tool Usage Guides

The core of this repo — how I actually run each of these tools in a real engagement, not just the man-page basics.

| Category | Tools |
|---|---|
| **Web & API Testing** | [Burp-Suites.md](Burp-Suites.md) · [OWASP-ZAP.md](OWASP-ZAP.md) · [Postman.md](Postman.md) · [FFUF.md](FFUF.md) · [CURL.md](CURL.md) |
| **Injection & Vulnerability Scanning** | [SQLMap.md](SQLMap.md) · [Nikto.md](Nikto.md) · [Nuclei.md](Nuclei.md) |
| **Network & Infrastructure** | [NMAP.md](NMAP.md) · [Nessus.md](Nessus.md) · [Metasploit.md](Metasploit.md) · [NetCat-NC.md](NetCat-NC.md) · [WireShark.md](WireShark.md) |
| **Password & Credential Testing** | [Hydra.md](Hydra.md) · [HashCat.md](HashCat.md) · [John.md](John.md) |
| **OSINT & Recon** | [OSINT-Recon-ng.md](OSINT-Recon-ng.md) |

---

## 📐 Methodology & Recon

| Topic | File |
|---|---|
| Web Application Pentest Methodology | [WAPT-Methodology.md](WAPT-Methodology.md) |
| Bug Bounty Recon Workflow | [Bug-Bounty-Recon.md](Bug-Bounty-Recon.md) |
| Directory & File Enumeration | [Directory-Enumeration.md](Directory-Enumeration.md) |
| OWASP Top 10 Reference | [OWASP-Top10.md](OWASP-Top10.md) |

---

## 📋 Vulnerability Quick-Reference

Short-form notes for fast recall during an engagement. For the full write-up on any of these — including *why* the vulnerability exists and how its impact plays out across different industries — see [From-Dev-To-Attacker](https://github.com/dheeraj-jayaswal/From-Dev-To-Attacker).

| Topic | File |
|---|---|
| Broken Authentication | [Broken-Authentication.md](Broken-Authentication.md) |
| CSRF | [CSRF.md](CSRF.md) |
| Cookie Security | [Cookie-Security.md](Cookie-Security.md) |
| IDOR | [IDOR.md](IDOR.md) |
| Insecure Deserialization | [Insecure-Deserialization.md](Insecure-Deserialization.md) |
| JWT Attacks | [JWT-Attacks.md](JWT-Attacks.md) |
| Path Traversal | [Path-Traversal.md](Path-Traversal.md) |
| SQL Injection | [SQL-Injection.md](SQL-Injection.md) |
| SSRF | [SSRF.md](SSRF.md) |
| Security Headers | [Security-Headers.md](Security-Headers.md) |
| Security Misconfiguration | [Security-Misconfiguration.md](Security-Misconfiguration.md) |
| Sensitive Data Exposure | [Sensitive-Data-Exposure.md](Sensitive-Data-Exposure.md) |
| XSS | [XSS.md](XSS.md) |

---

---


## 🧠 Testing Philosophy

> *"The best penetration testers think like developers first and attackers second. If you understand why code was written a certain way, you'll always find more than a scanner ever will."*

I approach every engagement in three phases:

**1. Understand before you attack** — Read the application. Use it as a real user. Understand the business logic before touching a single tool.

**2. Manual first, tools second** — Automated scanners find what they're configured to find. The interesting bugs are always found by thinking, not scanning.

**3. Report like a developer** — A finding that developers can't understand or reproduce is a finding that doesn't get fixed.

---


## 👤 About Me

- 👤 **Name** — Dheeraj Kumar Jayaswal
- 🌍 **Location** — Dublin, County Dublin, Ireland
- 💼 **Role** — Principal Penetration Testing Consultant | VikingCloud (previously Technology Lead – Offensive Security, Infosys Limited)
- 🎯 **Primary Focus** — Web Application & API Security — Offensive Security Consulting
- 🏆 **Experience** — 16+ Years in IT | 10+ Years in Offensive Security
- 🔎 **Edge** — Started as a full-stack developer (ASP.NET / SQL Server) — I think like a developer and attack like a hacker
- 🎓 **Pursuing** — OSCP (OffSec) · OSED (OffSec) → OSCE3
- 🏢 **Domains** — Income Tax · Banking · Retail · E-commerce · Freight Logistics · Education
- 📝 **Sharing** — Enterprise pentest field notes, methodology, and practical write-ups from real-world engagements

---


## 🏅 Certifications

| Certification | Issuer | Status |
|---|---|---|
| Certified Ethical Hacker (CEH) | EC-Council | ✅ 2021 |
| AWS Certified Solutions Architect – Associate | Amazon Web Services | ✅ 2022 |
| AWS Certified Cloud Practitioner | Amazon Web Services | ✅ 2022 |
| Executive Certificate in Cyber Security | IIT Kanpur | ✅ 2026 |
| OSWE — OffSec Web Expert (OSCE3 track) | OffSec | ✅ 2026 |
| OSEP — OffSec Experienced Penetration Tester | OffSec | ✅ 2026 |
| CRTP — Certified Red Team Professional | Altered Security | ✅ 2026 |
| CRTL — Certified Red Team Lead | Zero-Point Security (Fortra) | ✅ 2026 |
| CRTO — Certified Red Team Operator | Zero-Point Security (Fortra) | ✅ 2026 |

**Future direction — Red Teaming:** OSCP · OSED · CRTE (→ OSCE3)

---


## 📄 License

[![License](https://img.shields.io/badge/license-CC%20BY%204.0-blue)](LICENSE.md)
[![Last Commit](https://img.shields.io/github/last-commit/dheeraj-jayaswal/AppSec-From-The-Trenches)](https://github.com/dheeraj-jayaswal/AppSec-From-The-Trenches/commits/main)

⭐ If this helped you, consider starring the repo — it helps others find it too.

---


## 🤝 Connect

[LinkedIn](https://linkedin.com/in/dheerajkumarjayaswal) — open to consulting, collaboration, and security discussions.

---


<div align="center">

*Security is not a product. It is a mindset built one vulnerability at a time.*

**#AppSec · #PenTest · #WebSecurity · #APISecurity · #OffensiveSecurity**

</div>
