# 🌐 Devices Accidentally Exposed to the Internet  
## Threat Hunting Scenario – Azure & Microsoft Defender for Endpoint

---

## 📌 Overview

This repository documents a **threat hunting investigation** focused on identifying **virtual machines unintentionally exposed to the public internet** and determining whether those systems were compromised through **brute-force authentication attempts**.

The hunt was conducted in an **authorized Azure lab environment** using **Microsoft Defender for Endpoint (MDE)** and **Kusto Query Language (KQL)**. The primary system analyzed was **windows-target-1**, a shared services virtual machine responsible for infrastructure-related services.

---

## 🎯 Hunt Objectives

- Identify virtual machines exposed to the public internet  
- Detect excessive failed authentication attempts from external sources  
- Determine whether brute-force activity resulted in successful logins  
- Assess for post-authentication or lateral movement activity  
- Map observed behavior to **MITRE ATT&CK**  
- Recommend remediation and prevention strategies  

---

## 🧠 1. Preparation

**Goal:** Define the hunt scope and establish a hypothesis.

During routine maintenance, the security team reviewed shared services VMs (DNS, Domain Services, DHCP) to determine whether any systems had been mistakenly exposed to the public internet.

Some legacy systems in the environment do not enforce strict account lockout policies, creating a potential opportunity for brute-force authentication attempts if exposed externally.

**Hypothesis:**

> If a shared services VM was unintentionally internet-facing and lacked adequate account lockout protections, external actors may have attempted brute-force authentication, potentially leading to unauthorized access or further compromise.

---

## 📥 2. Data Collection

**Goal:** Gather relevant endpoint and authentication telemetry.

**Primary data sources:**

- `DeviceInfo` – identify internet-facing devices  
- `DeviceLogonEvents` – analyze failed and successful authentication attempts  

All queries focused on telemetry from the **previous 90 days**.

---

## 🔎 3. Data Analysis

### Identify Internet-Facing Devices

```kql
DeviceInfo
| where Timestamp >= ago(90d)
| where DeviceName == "windows-target-1"
| where IsInternetFacing == "1"
| order by Timestamp desc
````

**Finding:**

* `windows-target-1` was confirmed to be internet-facing

**Last observed internet exposure:**

* `2025-12-19T13:37:25.8286713Z`

---

### Detect Excessive Failed Authentication Attempts

```kql
DeviceLogonEvents
| where DeviceName == "windows-target-1"
| where Timestamp >= ago(90d)
| where ActionType == "LogonFailed"
| summarize FailedAttempts = count()
    by DeviceName, AccountName, LogonType, ActionType, RemoteIP
| where FailedAttempts >= 10
| order by FailedAttempts desc
```

**Finding:**

* Numerous external IPs performed repeated failed login attempts
* Behavior consistent with automated credential-guessing

---

### Validate Brute-Force Success

#### Observed Suspicious Source IPs

> **Disclaimer**
> The IP addresses listed below were observed during a **controlled, lab-based threat hunting exercise** conducted in an authorized Azure environment.
> These IPs represent sources of repeated failed authentication attempts consistent with automated brute-force behavior.
> They are provided **solely for educational and analytical purposes**, and **no attribution to specific individuals or organizations is implied**.

```kql
let SuspiciousIPs = dynamic([
"103.80.211.131","102.33.77.122","212.154.18.4","88.214.25.28",
"15.235.32.227","147.93.150.115","141.98.11.118","141.98.11.49",
"110.44.97.130","109.205.211.15","201.20.176.86","45.227.254.62",
"209.15.109.92","212.132.108.200","47.111.230.106","36.66.208.121",
"146.59.181.110","59.103.154.3","94.26.88.98","38.47.89.123",
"164.132.229.95","91.132.64.67","200.9.154.100","202.162.37.34",
"81.149.162.40","196.219.39.203","87.106.218.136","94.177.169.138",
"156.245.232.171","218.255.4.253","119.73.109.79",
"119.63.139.13","50.188.96.138"
]);
DeviceLogonEvents
| where DeviceName == "windows-target-1"
| where Timestamp >= ago(90d)
| where ActionType == "LogonSuccess"
| where RemoteIP in (SuspiciousIPs)
| project Timestamp, AccountName, LogonType, RemoteIP
| order by Timestamp desc
```

**Result:**

* No successful logins originated from suspicious IP addresses

---

### Review All Successful Logins

```kql
DeviceLogonEvents
| where DeviceName == "windows-target-1"
| where Timestamp >= ago(90d)
| where ActionType == "LogonSuccess"
| project Timestamp, AccountName, ActionType, LogonType, RemoteIP
| order by Timestamp desc
```

**Finding:**

* Successful logins limited to system accounts (`dwm-1`, `umfd-1`)
* No failed attempts associated
* Behavior consistent with normal Windows activity

---

## 🕵️ 4. MITRE ATT&CK Mapping

**Observed Technique:**

* **T1110 – Brute Force**

  * Tactic: Credential Access / Initial Access

**Assessment:**

* Brute-force attempts detected
* No successful compromise observed

---

## 🚨 5. Response

**Recommended actions:**

* Remove or restrict public internet exposure
* Enforce strong passwords and account lockout policies
* Continue monitoring authentication activity

---

## 🛠️ Azure Mitigation Steps

* Modify the VM **Network Security Group (NSG)**
* Remove inbound rules allowing RDP from `Any`
* Restrict access to approved IP ranges or VPN-only connectivity
* Enforce authentication policies via Local Security Policy or Azure AD
* Maintain alerting with Microsoft Defender for Endpoint

---

## 📝 6. Documentation

This hunt documented:

* Hypothesis and scope
* Data sources and KQL queries
* Analysis methodology
* MITRE ATT&CK alignment
* Remediation guidance

---

## 🔄 7. Improvement Opportunities

**Prevention:**

* Default-deny NSG rules
* Mandatory account lockout policies
* Just-In-Time (JIT) VM access

**Hunting Improvements:**

* Automated detection of internet-facing assets
* Alerting on excessive failed logins
* Threat intelligence enrichment

---

## ✅ Final Assessment

Although **windows-target-1** was unintentionally exposed and actively targeted, **no successful brute-force compromise occurred**. This investigation highlights the importance of **network hardening, credential protections, and proactive threat hunting**.

This project demonstrates a complete **blue team threat hunting workflow** from hypothesis to remediation.
