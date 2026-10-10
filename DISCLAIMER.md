# Legal Disclaimer & Limitation of Liability

**Software:** S3nomi Client Application (`s3nomi_app`)  
**Target Networks:** S3nomi Cloud Gateway & Autonomi Decentralized P2P Network  
**Notice Date:** October 2026  

---

## 1. Non-Custodial, Zero-Knowledge Architecture Notice

`s3nomi_app` is non-custodial software designed to operate under strict zero-knowledge principles. 

1. **No Key Custody:** Neither the developers, contributors, S3nomi gateway operators, nor Autonomi network node providers possess custody, copies, or escrow of your master vault passphrase, derived cryptographic keys, or unencrypted data.
2. **Permanent Data Loss Warning:**
   > [!CAUTION]
   > **IF YOU LOSE YOUR MASTER VAULT PASSPHRASE, YOUR DATA CANNOT BE RECOVERED BY ANYONE.**
   > There is mathematically and architecturally no "Forgot Password" feature, recovery backdoor, or customer support override. You are solely and exclusively responsible for securely backing up your vault passphrase.

---

## 2. Decentralized Content-Addressed Storage Notice

`s3nomi_app` interfaces with the Autonomi peer-to-peer decentralized storage network:

1. **Decentralized Distribution:** Once encrypted payloads are committed to the network, encrypted chunk data is partitioned across autonomous global P2P nodes according to content-addressed XOR network topology.
2. **Immutability & Cache Persistence:** While the S3nomi gateway manages bucket catalog pointers and container spools, decentralized chunks stored across autonomous P2P nodes may persist independently of gateway deletions.
3. **Cryptographic Erasure:** Because data stored on Autonomi is encrypted with ChaCha20-Poly1305 using keys derived from your vault passphrase, deleting local key material or omitting the key renders the ciphertext permanently unrecoverable, fulfilling legal standards for cryptographic erasure (GDPR Article 17).

---

## 3. "AS-IS" Warranty Disclaimer & Limitation of Liability

TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW:

1. **No Warranty:** THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, TITLE, ACCURACY, AND NON-INFRINGEMENT.
2. **No Guarantee of Availability:** THE DEVELOPERS DO NOT WARRANT THAT THE SOFTWARE OR CONNECTIONS TO S3NOMI GATEWAYS OR AUTONOMI PEER-TO-PEER NODES WILL BE UNINTERRUPTED, TIMELY, SECURE, OR ERROR-FREE, NOR THAT STORED DATA WILL REMAIN AVAILABLE IN PERPETUITY.
3. **Limitation of Liability:** IN NO EVENT SHALL THE AUTHORS, CONTRIBUTORS, OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES, LOSS OF DATA, REVENUE, PROFITS, OR GOODWILL, ARISING OUT OF OR IN CONNECTION WITH THE SOFTWARE, ITS USE, OR INABILITY TO USE, REGARDLESS OF THE THEORY OF LIABILITY (CONTRACT, TORT, NEGLIGENCE, STRICT LIABILITY, OR OTHERWISE).

---

## 4. Cryptographic Export & Regulatory Compliance

This software contains cryptographic functions (ChaCha20-Poly1305, BLAKE3, Argon2id/KDF) that may be subject to national and international export, import, and usage regulations (including U.S. Export Administration Regulations, EAR / ECCN 5D002). It is distributed publicly as open-source software under the license exception for publicly available mass-market cryptographic software. Users are solely responsible for compliance with local legal requirements regarding the use and import of strong cryptography.
