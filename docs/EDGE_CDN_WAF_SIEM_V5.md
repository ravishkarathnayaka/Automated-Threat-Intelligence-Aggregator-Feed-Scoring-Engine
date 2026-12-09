# Edge CDN, Cloud WAF & Enterprise SIEM Enforcement Guide (v5.0.0)

The **SENTINEL CTI Engine v5.0.0** expands automated perimeter defense across major global CDNs, layer-4/7 reverse proxies, next-generation firewalls, and cloud-scale SIEM platforms.

---

## 1. Fastly Next-Gen WAF / Signal Sciences Edge ACL (`FastlyWAFExporter`)
- **Endpoint**: `/api/v1/export/fastly-waf.json?min_score=75&acl_name=sentinel_threat_blocklist`
- **Format**: Batch create JSON entries (`ip`, `subnet`, `negated: false`) compatible with Fastly Edge ACL APIs.

## 2. Akamai Edge Network Lists (`AkamaiAppSecExporter`)
- **Endpoint**: `/api/v1/export/akamai-appsec.json?min_score=75`
- **Format**: Akamai Network Lists v2 IP/CIDR blocklist payload for App & API Protector enforcement.

## 3. HAProxy Layer-4/7 ACL Maps (`HAProxyACLExporter`)
- **Endpoint**: `/api/v1/export/haproxy-acl.map?min_score=75`
- **Usage**: `http-request deny if { src -f /etc/haproxy/sentinel_block.map }`

## 4. NGINX Geo Module Perimeter Blocklist (`NginxGeoDenyExporter`)
- **Endpoint**: `/api/v1/export/nginx-geo.conf?min_score=75`
- **Directive**: Generates `geo $sentinel_threat_block { default 0; ... }` blocks for ultra-fast O(1) radix-tree IP blocking in NGINX.

## 5. Imperva Cloud WAF ACL Policy (`ImpervaWAFExporter`)
- **Endpoint**: `/api/v1/export/imperva-waf.json?min_score=75`
- **Format**: Incapsula/Imperva Cloud WAF ACL JSON rules blocking both IP addresses and malicious URLs/domains.

## 6. Google Security Operations / Chronicle SIEM (`ChronicleSIEMExporter`)
- **Endpoint**: `/api/v1/export/chronicle-siem.txt?min_score=75`
- **Usage**: YARA-L UDM Reference List integration (`$e.target.ip in %sentinel_high_risk_iocs`).

## 7. Sumo Logic Cloud SIEM & Sophos Firewall XGS
- **`SumoLogicCSEExporter`**: Generates Sumo Logic CSE Match List JSON payloads with default 168-hour TTL.
- **`SophosXGExporter`**: Generates Sophos Firewall XGS Active Threat Response external threat feed lists.
