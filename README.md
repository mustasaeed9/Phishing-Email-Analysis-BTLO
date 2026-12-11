# Phishing Email Investigation & IoC Extraction (BTLO)

## Executive Summary
Performed a Tier 1 SOC static investigation on a suspicious email forwarded by an end user (`message/rfc822` attachment). The investigation revealed that threat actors abused a legitimate website contact form (`markgardner.com.au`) to deliver financial scam links hosted on Blogspot. Key artifacts—including originating mail server infrastructure, normalized UTC timestamps, and obfuscated URLs—were extracted, defanged, and documented for defensive blocking.

---

## Investigation Methodology & Key Findings

1. **Safe Static Triage:**
   * Opened the `.eml` file exclusively in a plain-text editor (Notepad) to prevent automatic rendering, tracking pixel execution, or accidental link clicks.
   * Separated the outer bounce/forwarding wrapper (`Undeliverable: Website contact form submission`) from the embedded original phishing payload (`Website contact form submission.eml`).

2. **Header & Timeline Analysis:**
   * **Primary Recipient:** `kinnar1975[@]yahoo[.]co[.]uk`
   * **Original Timestamp:** `Thu, 18 Mar 2021 15:13:56 +1100`
   * **Normalized Timestamp (UTC):** `18 March 2021 04:14 UTC`

3. **Infrastructure & Reverse DNS Attribution:**
   * Traced the `Received` header chain to identify the originating mail server IP: `103[.]9[.]171[.]10`.
   * Conducted a WHOIS / Reverse DNS lookup via DomainTools, resolving the host to `c5s2-1e-syd[.]hosting-services[.]net[.]au` (AS45638, Sydney, Australia).

4. **Attachment & Payload Analysis:**
   * Located the embedded `message/rfc822` attachment and inspected its `text/html` body.
   * Decoded `quoted-printable` obfuscation (`=3D` converted to `=` and soft line breaks removed) to uncover two concatenated lure URLs disguised as a high-income offer (`$6500 per day`).
   * Verified the landing page status safely via URL2PNG without direct browser interaction, confirming the hosting service (**Blogspot**) had already taken down the page (`Blog has been removed`).

---

## Indicators of Compromise (IoCs)

| Indicator Type | Value (Defanged) | Context / Role |
| :--- | :--- | :--- |
| **Originating IP** | `103[.]9[.]171[.]10` | Sending mail server IP in `Received` header |
| **Resolved Host (rDNS)** | `c5s2-1e-syd[.]hosting-services[.]net[.]au` | Hosting infrastructure associated with originating IP |
| **Attachment Name** | `Website contact form submission.eml` | Embedded `message/rfc822` phishing email |
| **Malicious URL 1** | `hxxps://35000usdperwwekpodf[.]blogspot[.]sg?p=9swg` | Primary scam landing page |
| **Malicious URL 2** | `hxxps://35000usdperwwekpodf[.]blogspot[.]co[.]il?o=0hnd` | Secondary concatenated scam landing page |

---

## MITRE ATT&CK Mapping
* **T1566 – Phishing:** Leveraged abused web contact forms to bypass basic reputation filters and deliver lure links.
* **T1204.001 – User Execution: Malicious Link:** Relied on social engineering (`Good earnings from $6500 per day`) to entice the victim into clicking the external Blogspot URLs.

---

## Containment & Remediation Recommendations
1. **Perimeter Blocking:** Block the identified Blogspot subdomains/URLs at the Secure Web Gateway (SWG) and DNS filtering layer.
2. **Email Purge:** Query mail server logs for emails matching the subject `Website contact form submission` or originating from `103[.]9[.]171[.]10`, and purge remaining copies from user mailboxes.
3. **Web Form Hardening:** Recommend implementing CAPTCHA and input validation on the abused contact form to prevent automated spam/phishing relay.

---

## Investigation Evidence

### 1. Email Header Inspection & Normalized UTC Timestamp
![Email Headers](1_headers.png)

### 2. Originating IP & Abused Web Form Path
![Originating IP](2_originating_ip.png)

### 3. Reverse DNS & WHOIS Attribution (DomainTools)
![Reverse DNS Lookup](3_rdns_whois.png)

### 4. HTML Body Inspection & Quoted-Printable URLs
![Malicious URLs](4_body_url.png)
