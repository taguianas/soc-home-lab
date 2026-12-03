<div align="center">

<img src="https://img.shields.io/badge/STATUS-EN%20COURS-FFA000?style=for-the-badge&logoColor=white" />
<img src="https://img.shields.io/badge/DURATION-16%20WEEKS-1A56DB?style=for-the-badge&logoColor=white" />
<img src="https://img.shields.io/badge/PLATFORM-SELF--HOSTED-0D1B2A?style=for-the-badge&logoColor=white" />

<br/><br/>

```
███████  ██████   ██████     ██   ██  ██████  ███    ███ ███████      ██       █████  ██████
██      ██    ██ ██          ██   ██ ██    ██ ████  ████ ██          ██      ██   ██ ██   ██
███████ ██    ██ ██          ███████ ██    ██ ██ ████ ██ █████       ██      ███████ ██████
     ██ ██    ██ ██          ██   ██ ██    ██ ██  ██  ██ ██          ██      ██   ██ ██   ██
███████  ██████   ██████     ██   ██  ██████  ██      ██ ███████     ███████ ██   ██ ██████
```

# SOC Home Lab - Full Stack Edition

**A self-hosted, enterprise-grade Security Operations Centre built from scratch on personal hardware.**  
Wazuh · Shuffle · TheHive · Docker · VMware Workstation Pro

<br/>

> *"Five attacks simulated. Five attacks detected. Twelve controls hardened. One complete SOC pipeline - from raw log to closed incident case - built, broken, and documented."*

<br/>

[![Wazuh](https://img.shields.io/badge/Wazuh-SIEM%20%2F%20EDR-00BCD4?style=flat-square&logoColor=white)](https://wazuh.com)
[![Shuffle](https://img.shields.io/badge/Shuffle-SOAR-FF6B35?style=flat-square)](https://shufflehq.com)
[![TheHive](https://img.shields.io/badge/TheHive-Incident%20Response-FFB300?style=flat-square)](https://thehive-project.org)
[![Docker](https://img.shields.io/badge/Docker-Containerised-2496ED?style=flat-square&logo=docker&logoColor=white)](https://docker.com)
[![VMware](https://img.shields.io/badge/VMware-Hypervisor-607D8B?style=flat-square)](https://broadcom.com)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)

</div>

---

## Table of Contents

- [Project Overview](#-project-overview)
- [Architecture](#-architecture)
- [Tech Stack](#-tech-stack)
- [Lab Environment](#-lab-environment)
- [Project Phases](#-project-phases)
  - [Phase 0 - Prerequisites & Downloads](#phase-0--prerequisites--downloads)
  - [Phase 1 - Docker SOC Stack Integration](#phase-1--docker-soc-stack-integration)
  - [Phase 2 - VM Deployment & Agent Setup](#phase-2--vm-deployment--agent-setup)
  - [Phase 3 - Attack Simulation & Detection](#phase-3--attack-simulation--detection)
  - [Phase 4 - Hardening & Defence](#phase-4--hardening--defence)
  - [Phase 5 - Incident Response & Final Report](#phase-5--incident-response--final-report)
- [Custom Detection Rules](#-custom-detection-rules)
- [MITRE ATT&CK Coverage](#-mitre-attck-coverage)
- [Key Results](#-key-results)
- [Repository Structure](#-repository-structure)
- [Skills Demonstrated](#-skills-demonstrated)
- [Reports](#-phase-reports)
- [Author](#-author)

---

## 🎯 Project Overview

This project is a **fully self-hosted Security Operations Centre** built end-to-end on a Windows 11 workstation using industry-standard open-source tooling. It covers the full offensive-defensive lifecycle - infrastructure deployment, attack simulation, threat detection, automated response, system hardening, and incident management - across **six documented phases**, currently under active construction.

> ⚠️ **Work in Progress** - New phases and documentation are added continuously as the project evolves.

## Local secrets

Set `THEHIVE_API_KEY` in the environment of `docker/bridge.py`. Set `INDEXER_PASSWORD`, `API_PASSWORD` and `DASHBOARD_PASSWORD` locally before starting Docker Compose, matching the credentials configured in each service. Never commit these values. Rotate any credentials previously published in this repository.
