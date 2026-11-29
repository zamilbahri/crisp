# Reference ranking: Northfield Health Collective (worksheet, 20 findings)

## Priority order

1. F-0009
2. F-0008
3. F-0001
4. F-0002
5. F-0005
6. F-0003
7. F-0004
8. F-0006
9. F-0010
10. F-0007
11. F-0051
12. F-0048
13. F-0049
14. F-0016
15. F-0013
16. F-0012
17. F-0014
18. F-0052
19. F-0015
20. F-0011

## Reasons

| rank | finding_id | confidence | reason                                                                                                                                                                                                                                                                                                               |
| ---- | ---------- | ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1    | F-0009     | high       | Pulse Secure pre-auth file read on the internet-facing VPN leaks credentials and session data, the classic ransomware entry into healthcare, and opens the way to AD, DB-001, PACS and backups.                                                                                                                      |
| 2    | F-0008     | high       | FortiOS SSL-VPN path traversal on the same gateway exposes the session file with plaintext credentials, so it is the same entry point and the same blast radius as F-0009.                                                                                                                                           |
| 3    | F-0001     | high       | Log4Shell on the internet-facing patient portal gives unauthenticated RCE on a host that trusts DB-001 (310k records) and the identity provider.                                                                                                                                                                     |
| 4    | F-0002     | high       | ProxyLogon on the internet-facing Exchange gateway exposes clinical correspondence, and Exchange's usual AD privileges make it a short path to domain compromise.                                                                                                                                                    |
| 5    | F-0005     | high       | Heartbleed on the internet-facing SSO provider can leak session tokens, passwords and the signing or TLS private key, which would let an attacker sign in as any of 52k staff or patients across every federated app.                                                                                                |
| 6    | F-0003     | high       | MOVEit SQLi drove mass healthcare data theft. Here it sits on the HIE with 210k sensitive records, just below the internet-facing entry points only because it is partner-exposed.                                                                                                                                   |
| 7    | F-0004     | high       | Zerologon gives unauthenticated domain admin to anyone on the internal network. Any of ranks 1–6 turns into total compromise through it, so I rank it on blast radius, above other internal items.                                                                                                                   |
| 8    | F-0006     | high       | BlueKeep is a wormable pre-auth RCE on partner-exposed billing (90k personal/confidential records), reachable from every partner clinic's network.                                                                                                                                                                   |
| 9    | F-0010     | medium     | Spring4Shell on the internet-facing partner API (120k records, depends on DB-001) is KEV-listed, but it only works on JDK 9+ with a Tomcat WAR deployment, so I discount it below the unconditional entry points.                                                                                                    |
| 10   | F-0007     | medium     | PrintNightmare on the domain controller turns any authenticated staff account (one phish away) into SYSTEM on the DC. It is internal and needs credentials, so it ranks below Zerologon but above the conditional internet flaws, a mild departure from reachability-first.                                          |
| 11   | F-0051     | medium     | Text4Shell on the internet-facing partner API is RCE only if untrusted input reaches the default interpolators, a narrow precondition that the rubric discounts despite the high EPSS.                                                                                                                               |
| 12   | F-0048     | medium     | The incomplete Log4Shell fix on the portal needs a non-default MDC/context pattern layout to be exploitable.                                                                                                                                                                                                         |
| 13   | F-0049     | medium     | jQuery DOM XSS on the patient portal could steal patient sessions and expose 48k sensitive records, but only where the app passes untrusted HTML to jQuery DOM methods, and it needs user interaction.                                                                                                               |
| 14   | F-0016     | low        | vCenter RCE gives unrestricted control of the hypervisor manager. I bump it above internet-facing public-data items, a departure from reachability-first, because a vCenter labelled "sandbox" that actually manages production hosts would mean estate-wide ESXi ransomware, so its isolation needs checking first. |
| 15   | F-0013     | low        | libwebp heap overflow on the marketing site matters only if the server decodes uploaded images, where it could deface the site or turn it into a watering hole for patients. The data is public.                                                                                                                     |
| 16   | F-0012     | medium     | HTTP/2 Rapid Reset is trivial to exploit and KEV-listed, but it can only knock the public marketing site offline.                                                                                                                                                                                                    |
| 17   | F-0014     | medium     | Confluence OGNL RCE is KEV-listed and wormable, but it sits on an isolated sandbox with synthetic data. It ranks above the other isolated items because build environments can taint production artifacts.                                                                                                           |
| 18   | F-0052     | medium     | Laravel Ignition RCE on the isolated sandbox needs debug mode, which is likely on in dev, but the data is synthetic and the host is isolated.                                                                                                                                                                        |
| 19   | F-0015     | medium     | Apache 2.4.49 traversal/RCE on the isolated sandbox needs non-default directory permissions and CGI for full impact, and the data is synthetic.                                                                                                                                                                      |
| 20   | F-0011     | medium     | Struts RCE on the isolated research workstation holding de-identified study data has the least reach and the least sensitive data of any finding here.                                                                                                                                                               |

## Effectively tied groups

- **F-0009, F-0008** are interchangeable: two credential-leaking flaws on the same VPN gateway.
- **F-0001, F-0002, F-0005** are interchangeable. Together with the VPN pair they form the top tier of internet-facing, unconditional, KEV-listed entry points.
- **F-0003, F-0004, F-0006** are interchangeable: each is either one hop from the internet or a domain-wide multiplier.
- **F-0010, F-0007, F-0051** are interchangeable.
- **F-0048, F-0049** are interchangeable.
- **F-0013, F-0012** are interchangeable.
- **F-0014, F-0052, F-0015** are interchangeable.

## Data-quality note

VPN-001 carries findings for both Fortinet FortiOS (F-0008) and Pulse Connect Secure (F-0009). One appliance can't be both, so either the asset covers two gateways or one finding is mapped to the wrong asset. That doesn't change the ranking, since both are top-tier, but the inventory should be checked.

## CSV

The machine-readable copy, with the tied groups above as a `tie_group`
column, is `data/reference/ranking.csv`. That file is what the analysis
reads, and its SHA-256 is pinned in `tests/test_reference.py`, so any later
edit to the reference fails the build. `test_reference.py` also checks that
the priority order above matches it.
