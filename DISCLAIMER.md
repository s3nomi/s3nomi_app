# Legal Disclaimer & Limitation of Liability

**Software:** s3nomi Client Application (`s3nomi_app`)  
**Target Networks:** s3nomi Cloud Gateway & Autonomi Decentralized P2P Network  
**Notice Date:** December 2026  

---

## 1. Non-Custodial Zero-Knowledge Payload Notice & S3 Metadata Scope

`s3nomi_app` is non-custodial client software that encrypts **object payload contents** and (by default under `"pm": "siv"`) **object path segments (filenames and virtual folder names)** locally prior to upload.

1. **No Key Custody (Including Family Guardian `S3G\x01`):** Neither the developers, contributors, s3nomi gateway operators, nor Autonomi network node providers possess custody, copies, or escrow of your master vault passphrase, 256-bit keyless Vault Key (`vk`), `.s3nomi-profile.v3` unlock passphrase, `S3G\x01` `2-of-3` Family Guardian shards (`0` server custody or social-graph rows), derived cryptographic keys, or decrypted object payloads.
2. **Permanent Data Loss Warning:**
   > [!CAUTION]
   > **IF YOU LOSE ALL COPIES OF YOUR MASTER VAULT PASSPHRASE, `.s3nomi-kit` / 24-WORD BIP-39 PHRASE, OR `2-OF-3` `S3G\x01` GUARDIAN CARDS, YOUR ENCRYPTED PAYLOADS CANNOT BE RECOVERED BY ANYONE.**
   > There is mathematically and architecturally no "Forgot Password" feature, recovery backdoor, or support override. You are solely and exclusively responsible for securely backing up your recovery material (and knowing your canonical `tenant_id`).
3. **S3 Metadata Boundary (Default `"pm": "siv"` Path Encryption vs. Cleartext S3 Routing Fields):**
   > [!WARNING]
   > **ZERO-KNOWLEDGE `S3N\x03` ENCRYPTION PROTECTS OBJECT PAYLOAD CONTENTS, AND DEFAULT `"pm": "siv"` PATH ENCRYPTION OBSCURES OBJECT PATH SEGMENTS ON `s3nomi_app` AND `s3nomi-cli`.**
   > Standard S3 routing and catalog metadata — including **S3 bucket names, `tenant_id`, upload/modification timestamps, exact framed ciphertext sizes (`plaintext_len + 48` bytes for single-chunk uploads), and cleartext full object keys / virtual folder paths (filenames) whenever opt-in `"pm": "cleartext"` (`--path-mode cleartext`) or external S3 tools are used** — are transmitted and stored in **cleartext** on your configured s3nomi gateway. **Never place Regulated Health Information (ePHI), Social Security Numbers, personal names, or confidential identifiers inside bucket names, folder paths, or cleartext filenames.**
4. **P2P Transport IP Exposure Notice:** Direct Out-of-Band Autonomi P2P reads and `Verify-on-Commit` probes expose your transport IP address to queried Autonomi swarm nodes unless you use a VPN, proxy, or Tor (or enable the opt-in **Privacy Proxy Read** setting for authenticated vault reads, which routes traffic over HTTPS via your gateway and counts against your egress allowance).

---

## 2. Regulatory & Compliance Scope Notice (No Standalone HIPAA / SOC 2 Certification)

1. **Not a Certified Medical, Compliance, or Custodial Service:** `s3nomi_app` is standalone open-source client software. Using `s3nomi_app` does **not** by itself render an organization "HIPAA Safe Harbor Exempt", HIPAA compliant, or SOC 2 Type I/II certified, nor does downloading or running this software establish a HIPAA Business Associate Agreement (BAA) with the authors or contributors.
2. **Operator Responsibility:** Regulated enterprises, healthcare Covered Entities, and Business Associates are solely responsible for implementing required administrative, physical, and audit safeguards, executing appropriate agreements with their chosen gateway operator, keeping ePHI/PII out of unencrypted S3 object keys and bucket names, and verifying organizational accessibility accommodations (see [`ACCESSIBILITY.md`](ACCESSIBILITY.md)).

---

## 3. Decentralized Content-Addressed Storage Notice

`s3nomi_app` interfaces with s3nomi gateways backed by the Autonomi peer-to-peer decentralized storage network:

1. **Decentralized Distribution:** Once encrypted payloads are committed to the Autonomi network, encrypted chunk ciphertexts are distributed across autonomous P2P nodes according to content-addressed XOR network topology.
2. **Immutability & Cache Persistence:** While the s3nomi gateway manages bucket catalog pointers and local spools, decentralized ciphertext chunks stored across autonomous P2P nodes may persist independently of gateway `DeleteObject` operations.
3. **Cryptographic Erasure Scope:** Because payload bytes committed to Autonomi are encrypted with ChaCha20-Poly1305 (`S3N\x03`) under keys derived from your vault passphrase and `tenant_id`, destroying all copies of the key material renders the stored payload ciphertext mathematically unrecoverable. Deleting cleartext S3 catalog metadata (`bucket`, `key`, timestamps) requires deleting the corresponding objects/buckets on the s3nomi gateway.

---

## 4. "AS-IS" Warranty Disclaimer & Limitation of Liability

TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW:

1. **No Warranty:** THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, REGULATORY COMPLIANCE, TITLE, ACCURACY, AND NON-INFRINGEMENT.
2. **No Guarantee of Availability:** THE DEVELOPERS DO NOT WARRANT THAT THE SOFTWARE OR CONNECTIONS TO S3NOMI GATEWAYS OR AUTONOMI PEER-TO-PEER NODES WILL BE UNINTERRUPTED, TIMELY, OR ERROR-FREE, NOR THAT STORED DATA WILL REMAIN AVAILABLE IN PERPETUITY.
3. **Limitation of Liability:** IN NO EVENT SHALL THE AUTHORS, CONTRIBUTORS, OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES, REGULATORY FINES, LOSS OF DATA, REVENUE, PROFITS, OR GOODWILL, ARISING OUT OF OR IN CONNECTION WITH THE SOFTWARE, ITS USE, OR INABILITY TO USE, REGARDLESS OF THE THEORY OF LIABILITY (CONTRACT, TORT, NEGLIGENCE, STRICT LIABILITY, OR OTHERWISE).

---

## 5. Cryptographic Export & Regulatory Compliance

This software contains strong cryptographic primitives (ChaCha20-Poly1305, Argon2id, BLAKE3, HMAC-SHA256) that may be subject to national and international export, import, and usage regulations (including U.S. Export Administration Regulations, EAR / ECCN `5D002`). It is published as publicly available open-source software. Users and redistributors are solely responsible for complying with applicable local export, import, and cryptographic regulations.
