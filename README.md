# APT43 (Kimsuky) CTF Writeup - Cybertrust MA Spring 2026

**1st place** finish at the Cybertrust Massachusetts Spring 2026 CTF (powered by Immersive Labs), competing against 14 teams across other Massachusetts colleges and universities.

This repository contains a full technical writeup of the Cyber Range Exercise (CRE), in which our team investigated a simulated APT43 (Kimsuky) intrusion against a fictional organization called Bartertown Group. The scenario covered the full attack lifecycle from initial access through exfiltration, and required identifying indicators of compromise across Sysmon and Windows event logs using Elastic/Kibana.

## What's in this repo

```
apt43-kimsuky-ctf-writeup.md   Full technical writeup: attack chain, evidence, KQL queries, Q&A
screenshots/                    Kibana log screenshots referenced in the writeup
```

## Competition format

The CTF had two scored components:

- **Cyber Range Exercise (CRE):** 4-hour team investigation answering 22 questions by hunting through Sysmon and Windows event telemetry in Elastic/Kibana
- **Executive Briefing:** 15-minute team presentation translating the technical attack chain into business-level impact and CIS control recommendations

## Skills demonstrated

- SIEM investigation using Elastic/Kibana (KQL, Discover, timeline pivoting)
- Sysmon log analysis (Event IDs 1, 7, 11, 22)
- Threat actor profiling and MITRE ATT&CK mapping
- IOC identification across a multi-stage intrusion chain
- Translating technical findings into executive-level communication

## Tools

- Elastic/Kibana (ELK Stack)
- Sysmon with sysmon-modular configuration
- Velociraptor (available in range; limited use due to technical issues)
- Flare VM

## Scenario summary

A North Korean state-sponsored group compromised a third-party document site used by Bartertown Group employees, replacing a legitimate file with a macro-enabled Word document. One employee opening the file triggered a DLL side-loading chain that led to process hollowing, credential theft via Mimikatz, internal phishing, lateral movement to a second workstation, and exfiltration of two top-secret documents from a restricted file server. The full chain spanned 7 MITRE ATT&CK phases in a single afternoon.
