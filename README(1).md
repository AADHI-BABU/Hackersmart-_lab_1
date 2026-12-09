# Active Directory Domain Controller Lab Walkthrough

## Output (Key Findings)

### Open Ports and Services

| Port | State | Service | Version / Details |
|---|---|---|---|
| 53/tcp | open | domain | Simple DNS Plus |
| 88/tcp | open | kerberos-sec | Microsoft Windows Kerberos |
| 135/tcp | open | msrpc | Microsoft Windows RPC |
| 139/tcp | open | netbios-ssn | Microsoft Windows netbios-ssn |
| 389/tcp | open | ldap | Microsoft Windows Active Directory LDAP |
| 445/tcp | open | microsoft-ds | SMB |
| 464/tcp | open | kpasswd5 | Kerberos password change |
| 593/tcp | open | ncacn_http | Microsoft Windows RPC over HTTP 1.0 |
| 636/tcp | open | tcpwrapped | LDAPS endpoint |
| 3268/tcp | open | ldap | Microsoft Windows Active Directory LDAP Global Catalog |
| 3269/tcp | open | tcpwrapped | Global Catalog over TLS |
| 3389/tcp | open | ms-wbt-server | Remote Desktop |
| 5985/tcp | open | http | Microsoft HTTPAPI httpd 2.0 |

### Analysis

- **Port 53 (DNS):** Domain name `DRY.MARTINI.BARS`.
- **Port 88 (Kerberos):** Active Directory authentication service.
- **Ports 389/3268 (LDAP):** Active Directory directory services.
- **Port 445 (SMB):** SMB signing was enabled but not required.
- **Port 3389 (RDP):** Remote desktop service.
- **Port 5985 (WinRM):** Remote management service.

### Host Script Results

```text
smb2-security-mode:
  3.1.1:
    Message signing enabled but not required
```

**Key Finding:** SMB signing was enabled but not required.

### Full Port Scan — Additional Ports

| Port | State | Service |
|---|---|---|
| 9389/tcp | open | Active Directory Web Services (ADWS) |
| 49664–52380/tcp | open | Dynamic RPC |

**Analysis:** The host was identified as a Domain Controller. The observed attack surface consisted primarily of Active Directory services.

---

## 3. Enumeration

### LDAP Anonymous Bind Test

**Result:** Operations error — anonymous bind disabled.

### DNS Zone Transfer Test

**Result:** Transfer failed — AXFR blocked.

### SMB Null Session — Shares Enumeration

**Output:**

| Share Name | Type | Comment |
|---|---|---|
| ADMIN$ | Disk | Remote Admin |
| C$ | Disk | Default share |
| IPC$ | IPC | Remote IPC |
| NETLOGON | Disk | Logon server share |
| notes | Disk | Custom share |
| SYSVOL | Disk | Logon server share |

**Key Finding:** A custom share named `notes` was visible during enumeration.

### RPCClient — User Enumeration

**Enumerated accounts:**

- `Administrator`
- `Guest`
- `krbtgt`
- `mprice`
- `athena.t0`
- `ATHENA_SVC`

**Key Finding:** `ATHENA_SVC` was identified as a service account.

### Domain Password Policy

**Output:**

```text
min_password_length: 7
password_properties: 0x00000000
```

**Analysis:** The observed minimum password length was 7 characters, and the returned password-properties value was `0x00000000`.

---

## 4. Initial Access — SMB Share Credential Leak

### Accessing the `notes` Share

The `notes` share contained a file named `notes.txt`.

### Contents of `notes.txt`

```text
- Order more gin for lakeside
- Look for an engagement ring
- Check that notes works from Linux Mint

creds
[REDACTED — credential value]
```

**Key Finding:** The share contained a credential in plaintext. The credential value is intentionally redacted in this repository.

### Credential Validation

**Result:** Successful authentication was reported during the lab.

---

## 5. Kerberoasting — Service Account TGS Hash

### Authenticated LDAP Enumeration

**Result:**

```text
ldap_bind: Strong(er) authentication required (8)
The server requires binds to turn on integrity checking if SSL/TLS are not already active.
```

**Analysis:** The LDAP connection attempt required integrity protection. LDAPS attempts were also reported as unsuccessful because of certificate issues.

### Service Account Finding

The lab identified the following service principal:

| Service Principal Name | Account | Group |
|---|---|---|
| `HTTP/athena.dry.martini.bar` | `ATHENA_SVC` | Remote Management Users |

A Kerberos TGS hash was obtained for the service account during the lab. The hash value is omitted from this public README.

**Key Finding:** `ATHENA_SVC` had the SPN `HTTP/athena.dry.martini.bar` and was identified as a Kerberoastable service account.

---

## 6. Hash Cracking

A captured TGS hash was tested in the lab using Hashcat.

**Output (Cracked):**

```text
Session..........: hashcat
Status...........: Cracked
Hash.Mode........: 13100 (Kerberos 5, etype 23, TGS-REP)
Recovered........: 1/1 (100.00%) Digests
```

**Key Finding:** The service-account password was recovered during the lab. The password and hash are intentionally omitted.

---

## 7. Foothold — WinRM Shell

### WinRM Login as `ATHENA_SVC`

**Output:**

```text
Info: Establishing connection to remote endpoint
Info: Connection successful

whoami
dry\athena_svc
```

### Group Membership Check

```text
BUILTIN\Remote Desktop Users
BUILTIN\Remote Management Users
BUILTIN\Pre-Windows 2000 Compatible Access
```

**Analysis:** The account was a member of Remote Management Users and Remote Desktop Users.

### Privilege Check

```text
SeMachineAccountPrivilege       Add workstations to domain                  Enabled
SeChangeNotifyPrivilege         Bypass traverse checking                    Enabled
SeIncreaseWorkingSetPrivilege   Increase a process working set              Enabled
```

**Analysis:** The listed privileges did not include `SeImpersonatePrivilege`.

---

## 8. Privilege Escalation — Password Reuse

### Testing Password Reuse on `athena.t0`

The lab recorded successful authentication as `athena.t0`.

**Output:**

```text
whoami
dry\athena.t0
```

**Key Finding:** The same password had been reused by `athena.t0`. The password value is intentionally omitted.

### Verifying Domain Admin Access

**Critical Groups:**

```text
BUILTIN\Administrators
DRY\Domain Admins
```

**Mandatory Label:**

```text
Mandatory Label\High Mandatory Level
```

### Domain Admins Verification

**Members:**

```text
Administrator
athena.t0
```

**Key Finding:** `athena.t0` was a member of Domain Admins.

### Privileges (Domain Admin)

```text
SeDebugPrivilege                Debug programs                                      Enabled
SeBackupPrivilege               Back up files and directories                       Enabled
SeRestorePrivilege              Restore files and directories                      Enabled
SeImpersonatePrivilege          Impersonate a client after authentication           Enabled
SeEnableDelegationPrivilege     Enable computer and user accounts for delegation   Enabled
```

---

## 9. Domain Compromise — DCSync

### DCSync — `krbtgt` Hash

The lab reported that the `krbtgt` account's credential material was retrieved during the DCSync stage.

Sensitive NTLM and Kerberos key values are intentionally redacted from this README.

**Key Finding:** The `krbtgt` credential material was obtained. This was recorded as the final objective of the lab.

---

## 10. Bonus — Golden Ticket

### Domain SID Lookup

The lab identified the domain SID:

```text
[REDACTED — domain SID]
```

### Golden Ticket Result

The lab recorded successful creation of an `Administrator.ccache` file.

### Using the Golden Ticket

**Result:** A shell as Administrator on the Domain Controller was reported.

Ticket-generation commands, ticket material, hashes, and other reusable authentication data are intentionally excluded from this public README.

---

## 11. Attack Path Summary

1. **SMB Share Enumeration** — A custom share named `notes` was discovered.
2. **Credential Exposure** — A plaintext credential was found in the share. Its value is redacted.
3. **Service Account Discovery** — `ATHENA_SVC` and its service principal were identified.
4. **Kerberos TGS Hash Recovery** — A TGS hash was obtained and recovered during the lab. Sensitive values are omitted.
5. **WinRM Foothold** — The lab recorded access as `ATHENA_SVC`.
6. **Password Reuse** — Reuse was identified for `athena.t0`, which was a Domain Admin.
7. **DCSync** — The lab recorded retrieval of `krbtgt` credential material.
8. **Golden Ticket (Bonus)** — The lab recorded an Administrator-level session on the Domain Controller.

---

## 12. Recommendations

### Critical Findings

| # | Finding | Risk | Recommendation |
|---|---|---|---|
| 1 | Plaintext credentials in SMB share | Critical | Remove the `notes` share; never store credentials in file shares; use a password manager. |
| 2 | Weak service account password | High | Enforce a strong password policy (minimum 14 characters and complexity); rotate service-account passwords regularly. |
| 3 | Password reuse | Critical | Use unique passwords for each account and enforce this through password policy. |
| 4 | SMB signing not required | High | Enable **Require SMB signing** through Group Policy. |
| 5 | No account lockout threshold observed | High | Configure an appropriate account-lockout policy. |
| 6 | Service account with SPN | High | Use Group Managed Service Accounts (gMSA) where appropriate. |
| 7 | LDAP signing configuration finding | Medium | Enforce LDAP signing and LDAPS across Domain Controllers. |
| 8 | `krbtgt` password not rotated | Critical | Rotate the `krbtgt` password according to Microsoft's documented recovery procedure. |

### Remediation Steps

#### Immediate

- Remove the `notes` share and any other shares containing credentials.
- Rotate credentials for affected accounts, including `mprice`, `ATHENA_SVC`, and `athena.t0`.
- Follow the documented Active Directory recovery procedure for `krbtgt`.
- Enable an appropriate account-lockout policy.
- Enforce SMB signing.

#### Short-term

- Implement Group Managed Service Accounts (gMSA) for services.
- Deploy a password manager for users.
- Conduct security-awareness training on credential handling.

#### Long-term

- Implement a tiered administration model (Tier 0/1/2).
- Deploy Privileged Access Management (PAM).
- Conduct regular security assessments.
- Monitor for Kerberoasting and DCSync-related activity, including relevant Event IDs such as 4769 and 4662.

---

## 13. Key Takeaways

### Lessons Learned

- SMB null sessions can expose information; review share permissions and custom shares.
- Service accounts with weak passwords can be exposed to Kerberoasting risk.
- Password reuse can turn one compromised account into a wider security incident.
- WinRM access should be restricted to appropriately authorized users.
- DCSync rights are highly privileged and should be carefully controlled.
- The `krbtgt` account is critical to Kerberos security and requires careful protection.

### Tools Used

| Tool | Purpose |
|---|---|
| Nmap | Port scanning and service detection |
| smbclient | SMB share enumeration |
| rpcclient | Active Directory user/group enumeration |
| Impacket GetUserSPNs | Service-account/SPN assessment |
| Hashcat | Password-hash auditing |
| Evil-WinRM | WinRM session testing |
| Impacket secretsdump | Domain credential-security assessment |
| Impacket ticketer | Kerberos ticket lab exercise |
| Impacket PsExec | Remote administration lab exercise |

### Defensive Countermeasures

| Area | Detection | Prevention |
|---|---|---|
| SMB Null Session | Monitor Event ID 4624 (Logon Type 3) in context | Disable unnecessary null-session access |
| Kerberoasting | Monitor Event ID 4769 and unusual service-ticket activity | Prefer AES encryption and strong managed service-account credentials |
| Password Reuse | Monitor unusual or repeated authentication failures | Enforce unique passwords |
| WinRM Access | Monitor remote logon activity, including Event ID 4624 | Restrict membership of Remote Management Users |
| DCSync | Monitor Event ID 4662 for directory-replication permissions being used | Restrict replication rights to authorized accounts |
| Golden Ticket | Investigate unusual Kerberos ticket activity and authentication anomalies | Protect and rotate the `krbtgt` account credentials following documented procedures |
