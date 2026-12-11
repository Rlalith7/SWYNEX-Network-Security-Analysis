# Network Security Analysis Report

**Task:** Task 2 – Network Security Analysis  
**Organization:** SWYNEX Technologies  
**Tools Used:** Wireshark, Nmap (`7.991`), ICMP (`ping`), Kali Linux  

---

## 1. Executive Summary

This report documents a defensive network traffic analysis conducted in a controlled laboratory environment. Packet captures were collected and analyzed in Wireshark across two scenarios:

1. **Application-Layer Traffic Analysis (`testfire.net`):** Inspection of unencrypted HTTP authentication and session traffic against an authorized demo web application (Altoro Mutual).
2. **Internal Lab Network Reconnaissance (`192.168.29.205` ↔ `192.168.29.108`):** Inspection of baseline ICMP reachability traffic, TCP Connect port-scanning signatures (`nmap -sT`), and exposed network services on a local VirtualBox lab target.

The analysis identifies critical defensive risks—including cleartext credential transmission, unencrypted session cookies, high-rate TCP `SYN`/`RST` reconnaissance bursts, and exposed legacy services—along with actionable remediation controls.

---

## 2. Controlled Lab Environment & Scope

All testing and packet captures were executed strictly within authorized lab boundaries:

| Parameter | Scenario 1: Web Application Traffic | Scenario 2: Internal VM Lab Traffic |
| :--- | :--- | :--- |
| **Observer / Source Host** | `192.168.29.205` (Kali Linux, `eth0`) | `192.168.29.205` (Kali Linux, `eth0`) |
| **Target Host** | `65.61.137.117` (`testfire.net` – Demo Site Only) | `192.168.29.108` (Oracle VirtualBox VM) |
| **Protocols Observed** | TCP, HTTP (`HTTP/1.1`) | ICMP, TCP |
| **Capture & Analysis Tools** | Wireshark (`http` display filter, HTTP Stream) | Wireshark (`icmp`, `tcp` filters), `ping`, `nmap` |

---

## 3. Protocol & Traffic Breakdown

### 3.1 Scenario 1: Unencrypted HTTP Authentication (`testfire.net`)

* **Display Filter Applied:** `http`
* **Observed Traffic Flow:**
  * Initial page retrieval via `GET / HTTP/1.1` and `GET /login.jsp HTTP/1.1` (Frames `4052`–`4431`).
  * Form submission via `POST /doLogin HTTP/1.1` (`Content-Type: application/x-www-form-urlencoded`, Frame `7102`), followed by a `302 Found` redirect (Frame `7111`) to `GET /bank/main.jsp HTTP/1.1` (Frame `7113`) and `200 OK` response (Frame `7134`).
  * A secondary request to `GET /bank/x HTTP/1.1` (Frame `7136`) resulted in `HTTP/1.1 404 Not Found` (Frame `7146`).

---

### 3.2 Scenario 2: Local Lab Connectivity & Reconnaissance (`192.168.29.108`)

#### A. ICMP Reachability Baseline
* **Command Executed:** `ping -c 4 192.168.29.108`
* **Display Filter Applied:** `icmp`
* **Observed Traffic Flow:**
  * Four ICMP Echo Requests (`Type 8`) were sent from `192.168.29.205` to `192.168.29.108` at ~1-second intervals (Frames `160`, `189`, `222`, `240`).
  * Four matching ICMP Echo Replies (`Type 0`, `ttl=64`) were returned with `0%` packet loss and an average round-trip time (RTT) of `4.258 ms`.

#### B. TCP Connect Port Scan (`nmap -sT`)
* **Command Executed:** `nmap -sT 192.168.29.108`
* **Display Filter Applied:** `tcp`
* **Observed Traffic Flow:**
  * Wireshark recorded a high-frequency burst of outbound TCP `SYN` packets from `192.168.29.205` targeting sequential and common service ports (`1025`, `110`, `199`, `3389`, `8888`, `3306`, `554`, `80`, `8080`, `113`, `21`, `993`, etc.) within milliseconds (Frames `166`–`179`).
  * **Closed Ports (977 ports):** Target `192.168.29.108` immediately responded with TCP `RST, ACK` packets (Frames `168`–`169`).
  * **Open Ports (23 ports):** Target completed the full TCP three-way handshake (`SYN` → `SYN, ACK` → `ACK`), completing all 1,000 scanned ports in `0.88 seconds`.

---

## 4. Security Findings & Risk Analysis

### Finding 1: Cleartext Credential Transmission over HTTP
* **Severity:** High
* **Evidence:** Following the HTTP stream on Frame `7102` (`POST /doLogin HTTP/1.1`) exposed the URL-encoded request body in plaintext:
  ```text
  uid=jsmith&passw=Demo1234&btnSubmit=Login
