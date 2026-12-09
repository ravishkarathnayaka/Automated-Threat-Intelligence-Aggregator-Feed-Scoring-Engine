# Changelog

All notable changes to the **Automated Threat Intelligence Aggregator & Feed Scoring Engine** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [5.0.0] - 2026-12-09

### Added
- **Edge CDN, Cloud WAF, Reverse Proxy & Enterprise SIEM Exporters**:
  - FastlyWAFExporter: Fastly Next-Gen WAF / Signal Sciences Edge ACL JSON exporter (/api/v1/export/fastly-waf.json).
  - AkamaiAppSecExporter: Akamai Network Lists v2 App & API Protector JSON exporter (/api/v1/export/akamai-appsec.json).
  - HAProxyACLExporter: HAProxy layer-4/7 ACL map file exporter (/api/v1/export/haproxy-acl.map).
  - NginxGeoDenyExporter: NGINX 
gx_http_geo_module O(1) radix-tree perimeter blocklist exporter (/api/v1/export/nginx-geo.conf).
  - ImpervaWAFExporter: Imperva Cloud WAF / Incapsula ACL policy JSON exporter (/api/v1/export/imperva-waf.json).
  - ChronicleSIEMExporter: Google Security Operations (Chronicle) Reference List exporter (/api/v1/export/chronicle-siem.txt).
  - SumoLogicCSEExporter: Sumo Logic Cloud SIEM Match List JSON exporter.
  - SophosXGExporter: Sophos Firewall XGS Third-Party Threat Feed exporter.

- **Next-Gen Multi-Feed Threat Telemetry Collectors**:
  - GreyNoiseRIOTCollector, PulsediveIOCCollector, BinaryDefenseCollector, StamparmIPsumCollector, FireHOLLevel1Collector, TalosIntelCollector, CleanMXPhishingCollector.

- **Protocol Security, Supply-Chain & Covert Channel Analyzers**:
  - JA4QFingerprintProcessor: HTTP/3 QUIC Initial transport fingerprint analyzer.
  - DNSSECValidationProcessor: DNSSEC RRSIG/DS validation and cryptographic downgrade detector.
  - SPFDMARCSpoofingProcessor: Email SPF/DMARC domain spoofing risk analyzer.
  - JWTAlgorithmConfusionProcessor: JWT lg:none, kid traversal/SQLi, and jku SSRF detector.
  - WebSocketC2FrameProcessor: WebSocket covert C2 frame periodicity and masking anomaly detector.
  - ContainerImageDigestProcessor: OCI container registry and SHA-256 supply-chain digest validator.
  - StegoLSBPayloadDetector: LSB steganography Pair-of-Values chi-square anomaly detector.

- **Robust Statistics, Sequential Testing & Game-Theoretic Scoring Models**:
  - HuberRobustAggregator: Outlier-resistant Huber M-estimator consensus engine (/api/v1/scoring/huber-consensus).
  - JensenShannonDivergenceScorer: Symmetric bounded JSD threat drift evaluator (/api/v1/scoring/jensen-shannon).
  - SPRTSequentialTester: Wald Sequential Probability Ratio Test for fast IOC confirmation (/api/v1/scoring/sprt).
  - ShapleyFeedAttribution: Cooperative game-theory exact Shapley feed attribution (/api/v1/scoring/shapley-attribution).
  - IsolationDepthAnomalyScorer, EWMAControlChartScorer, and BayesianChangepointScorer (BOCPD).

- **CLI Subcommands & Web Portal Expansion**:
  - Added 8 CLI subcommands (ja4q, dnssec, spf-dmarc, jwt-check, huber-score, sprt, js-drift, shapley).
  - Added Fastly, Akamai, HAProxy, NGINX, Imperva, and Chronicle cards and client-side preview generators to the Web Portal.

---
## [4.5.0] - 2026-11-25

### Added
- **Cloud Gateways, WAF & IAM Post-Login Enforcement Exporters**:
  - TraefikMiddlewareExporter: Traefik Kubernetes Ingress Middleware CRD generator (/api/v1/export/traefik-middleware.yaml).
  - AzureFrontDoorWAFExporter: Microsoft Azure Front Door and CDN WAF policy custom rule exporter (/api/v1/export/azure-front-door.json).
  - Auth0ActionThreatGuardExporter: Auth0 Post-Login Action Node.js script exporter (/api/v1/export/auth0-action.js).

- **Next-Gen Curated & Commercial Telemetry Collectors**:
  - CuratedIntelCollector: High-confidence curated IR and commercial threat feed aggregator.
  - ThreatFoxASNCollector: abused.ch ThreatFox ASN infrastructure collector.
  - MaltiverseIOCCollector: Maltiverse OSINT multi-threat intelligence collector.

- **Advanced Protocol & Evasion Analyzers**:
  - JA4SSHFingerprintProcessor: Fox-IT JA4SSH interactive SSH tunnel and brute-force profiler.
  - DomainFrontingDetector: TLS SNI vs HTTP Host header CDN domain-fronting detector.
  - SubdomainTakeoverProcessor: Dangling CNAME cloud provider abandonment vulnerability analyzer.

- **Stochastic Scoring & Mitigation Engines**:
  - EntropyCompressionScorer: Shannon entropy and Deflate compression ratio anomaly scorer.
  - ThreatMitigationMDP: Markov Decision Process (MDP) automated incident response action engine.

- **CLI Commands & Web Portal Updates**:
  - Added CLI subcommands ja4ssh, domain-fronting, subdomain-takeover, and mdp-mitigate.
  - Added Traefik, Azure Front Door, and Auth0 export cards with interactive client-side preview generation.

---
## [4.0.0] - 2026-11-09

### Added
- **SASE, CASB, Cloud WAF & Calico CNI Exporters**:
  - `NetskopeCASBExporter`: Netskope REST API v2 Custom URL & IP List JSON exporter (`/api/v1/export/netskope-casb.json`).
  - `ZscalerZIAExporter`: Zscaler Internet Access (ZIA) Secure Web Gateway custom URL category exporter (`/api/v1/export/zscaler-zia.json`).
  - `GoogleCloudArmorExporter`: Google Cloud Armor edge WAF SecurityPolicy rules exporter (`/api/v1/export/cloud-armor.json`).
  - `AWSWAFv2Exporter`: AWS WAFv2 Regional and CloudFront IPSet JSON exporter.
  - `CalicoPolicyExporter`: Project Calico v3 GlobalNetworkPolicy Kubernetes CNI manifest exporter (`/api/v1/export/calico-policy.yaml`).
  - `KongGatewayExporter`: Kong API Gateway `ip-restriction` plugin configuration exporter.
  - `DatadogSIEMExporter`: Datadog Cloud SIEM Reference Table JSON exporter.

- **Next-Gen OSINT, C2 & Ransomware Telemetry Collectors**:
  - `BotvrijCollector`: Botvrij.eu open-source malware destination IP and domain collector.
  - `EmergingThreatsCollector`: Proofpoint Emerging Threats (ET) compromised host IP collector.
  - `PhishStatsCollector`: PhishStats real-time high-risk phishing URL telemetry collector.
  - `MalwareDomainListCollector`: MalwareDomainList exploit kit and distribution host collector.
  - `MontySecurityC2Collector`: MontySecurity C2 Tracker (Cobalt Strike, Sliver, Havoc, Brute Ratel) collector.
  - `RansomwareLiveCollector`: Ransomware.live active extortion group portal and C2 domain collector.
  - `DShieldScannerCollector`: SANS Internet Storm Center (ISC) DShield top attacking subnet collector.
  - `BruteForceBlockerCollector`: BruteForceBlocker automated SSH/credential stuffing IP collector.

- **Network Stack, Cryptographic & DNS Covert Channel Processors**:
  - `JA4HFingerprintProcessor`: Fox-IT JA4H HTTP client header and cookie fingerprint analyzer.
  - `JA4LLatencyProcessor`: Fox-IT JA4L light-distance/latency and hop-count proxy/Tor detector.
  - `JA4TTCPProcessor`: Fox-IT JA4T TCP SYN stack and raw-socket stateless scanner detector.
  - `DNSTunnelingDetector`: High-entropy subdomain exfiltration (iodine/dnscat2) covert channel detector.
  - `FastFluxDNSDetector`: Single-Flux and Double-Flux multi-ASN botnet proxy rotation detector.
  - `BGPRPKIValidator`: BGP Route Origin Validation (RPKI ROA) and sub-prefix hijack evaluator.
  - `PEImphashProcessor`: Windows Portable Executable (PE) ImpHash and Authenticode signature analyzer.

- **Evidential Reasoning, Point Processes & Optimal Transport Scoring Models**:
  - `DempsterShaferScorer`: Dempster-Shafer Evidence Theory (Belief, Plausibility & Pignistic probability) multi-feed fusion (`/api/v1/scoring/dempster-shafer`).
  - `HawkesProcessIntensityModel`: Self-exciting Hawkes point process for clustered APT swarm velocity (`/api/v1/scoring/hawkes-intensity`).
  - `WassersteinDriftEvaluator`: 1-D Earth Mover's Distance ($W_1$) optimal transport feed drift evaluator (`/api/v1/scoring/wasserstein-drift`).
  - `CUSUMChangePointDetector`: Page's tabular Cumulative Sum sequential regime shift detector.
  - `ThompsonSamplingBandit`: Multi-Armed Bandit adaptive threat feed polling scheduler.
  - `BrierScoreCalibrator`: Quadratic proper scoring rule for empirical feed probability calibration.
  - `BhattacharyyaDistanceScorer`: Bhattacharyya coefficient and distance for MITRE ATT&CK campaign attribution.

- **CLI Subcommands & Web Portal Enhancements**:
  - Added CLI subcommands: `ja4h`, `ja4t`, `dns-tunnel`, `rpki`, `dempster`, `hawkes`, and `cusum`.
  - Added Netskope CASB, Zscaler ZIA, Google Cloud Armor, and Project Calico export cards and live previewers to the web portal.
  - Added architectural guides: `docs/SASE_CASB_CLOUD_WAF_ENFORCEMENT.md` and `docs/EVIDENTIAL_REASONING_POINT_PROCESSES.md`.

---

## [3.5.0] - 2026-10-27

### Added
- **Cloud-Native Service Mesh & Zero Trust Enforcers**:
  - `IstioPolicyExporter`: Istio Service Mesh AuthorizationPolicy DENY manifest exporter (`/api/v1/export/istio-policy.yaml`).
  - `CiliumPolicyExporter`: Cilium eBPF NetworkPolicy L3/L4/L7 egress denial manifest exporter (`/api/v1/export/cilium-policy.yaml`).
  - `EnvoyProxyExporter`: Envoy Proxy RBAC network filter denial configuration exporter.
  - `OktaZoneExporter`: Okta Identity Cloud Network Zone IP blocklist REST API payload exporter (`/api/v1/export/okta-zone.json`).
  - `TailscaleACLExporter`: Tailscale Tailnet ACL kernel drop policy exporter.
  - `CloudflareZeroTrustExporter`: Cloudflare Zero Trust Gateway list items exporter.
  - `OpenSearchMonitorExporter`: OpenSearch Security Analytics threat detector monitor JSON exporter.

- **Next-Gen Threat Telemetry Collectors**:
  - `CybercrimeTrackerCollector`: Malware control panel & C2 host intelligence collector.
  - `ThreatFoxCollector`: ThreatFox payload download URL and SHA256 IOC collector.
  - `OpenPhishCollector`: OpenPhish verified phishing URL telemetry collector.
  - `AbuseIPDBCollector`: High-confidence AbuseIPDB IP blacklist collector.
  - `IPSumCollector`: Multi-source aggregated reputation threat IP collector.
  - `StratosphereLabCollector`: IoT botnet C2 network capture feed collector.
  - `MalcodeCollector`: Drive-by malware payload domain database collector.

- **Deep Threat Feature Processors**:
  - `JA4SFingerprintProcessor`: Fox-IT JA4S TLS server response fingerprint analyzer.
  - `JA4XCertificateProcessor`: Fox-IT JA4X X.509 certificate extension fingerprint analyzer.
  - `DNSOverHTTPSDetector`: DNS-over-HTTPS (DoH) and DoT egress evasion detector.
  - `DGAHellingerClassifier`: Hellinger distance character frequency DGA classifier.
  - `BeaconJitterAnalyzer`: C2 beacon inter-arrival regularity and jitter variance estimator.
  - `TLSALPNAnomalyClassifier`: TLS ALPN application layer protocol negotiation anomaly classifier.
  - `SSLCertificateValidityEvaluator`: X.509 certificate lifespan anomaly evaluator.

- **Stochastic Scoring & Information Geometry Models**:
  - `DirichletMultinomialScorer`: Dirichlet-Multinomial Bayesian multi-category threat classifier.
  - `HITSAuthorityScorer`: Kleinberg HITS threat hub and authority centrality model.
  - `GumbelExtremeValueModel`: Gumbel Type-I extreme value distribution for rare APT volume surges.
  - `KLDivergenceEvaluator`: Relative entropy and Jensen-Shannon feed drift evaluator.
  - `LaplaceSmoothingTracker`: Additive Laplace precision smoothing estimator.
  - `MahalanobisDistanceScorer`: Regularized multivariate outlier detector for correlated telemetry.
  - `BrayCurtisDissimilarityTracker`: Bray-Curtis ecological dissimilarity for feed portfolio uniqueness.

- **REST API Endpoints & CLI Subcommands**:
  - Added `/api/v1/export/istio-policy.yaml`, `/api/v1/export/cilium-policy.yaml`, and `/api/v1/export/okta-zone.json`.
  - Added `/api/v1/scoring/dirichlet` and `/api/v1/scoring/jitter-analysis`.
  - Added CLI commands `ja4s`, `jitter`, `dirichlet`, and `doh`.
  - Updated web portal dashboard with Istio, Cilium, and Okta Zero Trust export cards.

---

## [3.0.0] - 2026-10-24

### Added
- **Next-Gen Enterprise Firewalls & Cloud-Native Exporters**:
  - CiscoFirepowerExporter: Cisco Firepower Management Center (FMC) Host & Network Object JSON generator (/api/v1/export/cisco-firepower.json).
  - JuniperSRXExporter: Juniper Junos SRX dynamic address-book and address-set CLI generator (/api/v1/export/juniper-srx.set).
  - SonicWallExporter: SonicWall SonicOS Address Object and Group configuration generator.
  - AristaEOSExporter: Arista EOS IP access-list drop rule configuration exporter.
  - F5BigIPExporter: F5 BIG-IP AFM IP intelligence internal data-group TMSH generator.
  - ModSecurityWAFExporter: OWASP ModSecurity Core Rule Set (CRS) SecRule enforcement generator.
  - K8sNetworkPolicyExporter: Kubernetes NetworkPolicy egress restriction manifest exporter (/api/v1/export/k8s-policy.yaml).

- **Advanced Threat Telemetry Collectors**:
  - AlienVaultOTXCollector: AlienVault Open Threat Exchange (OTX) pulse indicator collector.
  - PaloAltoUnit42Collector: Palo Alto Networks Unit 42 research playbook and threat actor indicator collector.
  - CryptojackingPoolCollector: Illicit Monero mining pool and stratum endpoint blocklist collector.
  - RansomwareTrackerCollector: Active ransomware C2 payment and extortion portal collector.
  - TorExitNodeCollector: Official Tor Project exit consensus relay collector.
  - PhishuntCollector: Phishunt.io suspicious credential phishing URL and domain collector.
  - CertStreamCollector: Certificate Transparency (CT) log SSL/TLS certificate brand spoof collector.

- **High-Performance Threat Processors**:
  - JA3SFingerprintProcessor: TLS Server Hello JA3S cryptographic fingerprint classifier.
  - HasshSSHProcessor: SSH client and server HASSH network fingerprint analyzer.
  - DomainTyposquatEvaluator: Levenshtein edit distance typosquatting and brand impersonation evaluator.
  - IPv6EUI64Extractor: SLAAC modified EUI-64 embedded physical MAC address and OUI extractor.
  - HTTPHeaderEntropyEvaluator: HTTP response header ordering, entropy, and C2 fingerprint evaluator.
  - BGPCommunityRiskEvaluator: BGP route community attribute and blackhole signaling risk evaluator.
  - PayloadEntropyEvaluator: Binary payload Shannon entropy and Chi-square packing detector.

- **Stochastic Scoring & Graph Models**:
  - BetaDistributionScorer: Conjugate Beta-Binomial Bayesian confidence and epistemic variance model (/api/v1/scoring/beta-distribution).
  - PageRankThreatGraph: Random-walk PageRank indicator influence in infrastructure co-occurrence graph (/api/v1/scoring/pagerank).
  - ParetoDecayModel: Heavy-tailed Pareto power-law decay model for persistent APT infrastructure.
  - AnomalyZScoreDetector: Rolling Z-score anomaly detector for feed volumetric surges.
  - EMASmoother: Dual-window Exponential Moving Average confidence and volatility smoother.
  - CosineSimilarityClusterer: Multi-hot vector cosine similarity clusterer for APT campaign attribution.
  - JaccardOverlapTracker: Multi-feed pairwise Jaccard similarity tracker for vendor redundancy.

- **CLI & Web Portal Enhancements**:
  - CLI subcommands: 	yposquat, pagerank, hassh, eta-score.
  - Portal UI export cards and client preview handlers for Cisco Firepower, Juniper SRX, and Kubernetes.
  - Comprehensive architectural guides: docs/STOCHASTIC_GRAPH_MODELS_V3.md and docs/CLOUD_NATIVE_ENFORCEMENT_GUIDE.md.

### Changed
- Promoted engine version to v3.0.0.
- Synchronized web portal static assets to FastAPI backend distribution directory.
- Test suite expanded to 287 passing tests with 100% pass rate.



## [2.5.0] - 2026-10-22

### Added
- **Modern Enterprise SIEM / SOAR & Firewall Exporters**:
  - `SplunkLookupExporter`: Splunk ES threat intelligence lookup table CSV generator (`/api/v1/export/splunk.csv`).
  - `TaniumExporter`: Tanium Threat Response OpenIOC package JSON generator (`/api/v1/export/tanium.json`).
  - `PaloAltoEDLExporter`: Palo Alto Networks PAN-OS External Dynamic List generator (`/api/v1/export/palo-alto-edl.txt`).
  - `Snort3Exporter`: Modern Snort 3 IPS Lua rule generator (`/api/v1/export/snort3.rules`).
  - `VyOSExporter`: VyOS and EdgeRouter firewall address-group script generator (`/api/v1/export/vyos.sh`).
  - `ZeekNoticeExporter`: Zeek Bro notice policy and alarm script generator.
  - `CrowdStrikeFDRExporter`: CrowdStrike Falcon Data Replicator Athena SQL query exporter.
  - `MISPFeedManifestExporter`: MISP Feed manifest and warninglist exporter.

- **Advanced Threat Telemetry Collectors**:
  - `InversionDNSBLCollector`: Malicious spam and spammer IP blocklist collector.
  - `RutgersBadHostsCollector`: Rutgers bad hosts automated scanner IP collector.
  - `BambenekC2Collector`: Bambenek Consulting master C2 domain intelligence collector.
  - `MalwareBazaarCollector`: Abuse.ch MalwareBazaar SHA256 malware payload collector.
  - `ThreatViewCSCollector`: ThreatView.io high-confidence Cobalt Strike C2 collector.
  - `ViriBackC2Collector`: ViriBack C2 Tracker malware panel and command node collector.
  - `FeodoTrackerCollector`: Feodo Tracker aggressive botnet C2 IP collector.
  - `SSLBLBotnetCollector`: Abuse.ch SSLBL botnet C2 IP and port collector.

- **Next-Generation Indicator Processors**:
  - `WhoisRegistrarClassifier`: Domain registrar reputation and privacy guard classifier.
  - `JA4FingerprintProcessor`: Fox-IT JA4 TLS client network fingerprint analyzer.
  - `ASNPeerEvaluator`: BGP upstream transit and ASN peer connectivity risk evaluator.
  - `FaviconHashCalculator`: Web application favicon MurmurHash3 fingerprint calculator.
  - `CoOccurrenceClusterer`: Indicator co-occurrence clusterer for APT campaign attribution.
  - `CertificateSerialNormalizer`: X.509 certificate serial number and thumbprint normalizer.
  - `DGANgramClassifier`: Domain character bigram transition probability classifier for DGAs.
  - `UserAgentAnomalyDetector`: User-Agent structure anomaly and entropy evaluator.

- **Stochastic Scoring & Mathematical Models**:
  - `MarkovThreatStateModel`: Discrete-time Markov chain threat infrastructure life cycle transition model.
  - `InformationGainEvaluator`: Shannon information gain evaluator for multi-feed corroboration.
  - `WeibullReliabilityModel`: 2-parameter Weibull distribution hazard rate model for infrastructure obsolescence.
  - `KalmanConfidenceFilter`: 1-Dimensional Kalman filter for dynamic confidence state estimation.
  - `GiniFeedDiversity`: Gini-Simpson feed diversity index for vendor independence assessment.

- **API Endpoints & CLI Capabilities**:
  - Mathematical simulation endpoint: `POST /api/v1/scoring/simulate`.
  - Modern export endpoints: `/api/v1/export/splunk.csv`, `/palo-alto-edl.txt`, `/tanium.json`, `/snort3.rules`, `/vyos.sh`.
  - CLI subcommands: `ja4`, `favicon`, `markov`, `kalman`, `telemetry`.
  - CLI export flag: `--json-export` for JSON metadata wrapping.

- **Technical Documentation & Web Portal UI**:
  - `docs/MATHEMATICAL_MODELS_V2.md`: Formal mathematical specification of Markov, Weibull, and Kalman filters.
  - `docs/ENTERPRISE_SIEM_TAXONOMY.md`: Enterprise SIEM/SOAR ingestion reference matrix.
  - Interactive UI export cards and client generation logic for Splunk, Tanium, Palo Alto EDL, and Snort 3.

### Changed
- Synchronized web portal assets from `web/` to `api/web/`.
- Upgraded test suite coverage to 259 passing tests with 100% pass rate.

---

## [2.4.0] - 2026-10-21

### Added
- **Enterprise SIEM & SOAR Exporters**:
  - `ElasticExporter`: Elasticsearch and OpenSearch bulk NDJSON export endpoint (`/api/v1/export/elastic.ndjson`).
  - `WazuhExporter`: Wazuh Constant Database (CDB) list threat rule generator (`/api/v1/export/wazuh.cdb`).
  - `AWSNetworkFirewallExporter`: Stateful IP drop rule group JSON specification (`/api/v1/export/aws-firewall.json`).
  - `AzureFirewallExporter`: Azure Firewall IP Groups ARM template exporter.
  - `QRadarExporter`: IBM QRadar Reference Set CSV and Reference Map JSON exporter.
  - `SigmaExporter`: Vendor-neutral Sigma detection rule generator (`/api/v1/export/sigma.yml`).
  - `SentinelOneExporter`: SentinelOne Deep Visibility S1QL query exporter (`/api/v1/export/sentinelone.s1ql`).
  - `MicrosoftSentinelExporter`: Microsoft Sentinel and Defender KQL hunting query exporter (`/api/v1/export/kql.txt`).
  - `CrowdStrikeExporter`: CrowdStrike Falcon Custom IOC CSV exporter (`/api/v1/export/crowdstrike.csv`).
  - `OpenDNSUmbrellaExporter`: Cisco Umbrella destination blocklist exporter.

- **Threat Feed Collectors**:
  - `GreyNoiseCollector`: Benign internet noise and malicious scanner IP collector.
  - `VXVaultCollector`: Malware distribution repository URL collector.
  - `CINSScoreCollector`: CINS Army malicious IP score feed collector.
  - `SpamhausDROPCollector`: Spamhaus Don't Route Or Peer (DROP/EDROP) network block collector.
  - `GreenSnowCollector`: GreenSnow automated attack IP blocklist collector.
  - `TweetFeedCollector`: Social intelligence OSINT malware indicator collector.
  - `PhishTankCollector`: Community verified phishing URL collector.
  - `DataplaneCollector`: Dataplane protocol attack feed collector.

- **Advanced Indicator Processors**:
  - `ASNReputationProcessor`: Autonomous System Number reputation and bulletproof host classifier.
  - `SubdomainFlattener`: Dynamic DNS (DDNS) detection and subdomain extractor.
  - `SSDeepComparator`: Context-triggered piecewise fuzzy hashing similarity matcher.
  - `CVSSParser`: CVE CVSS v3.1 vector parser and metrics extractor.
  - `UserAgentValidator`: Malicious HTTP User-Agent scanner fingerprint detector.
  - `MACNormalizer`: Hardware EUI-48 and EUI-64 MAC address sanitizer.
  - `EmailAddressSanitizer`: Phishing email recipient and sender domain validator.
  - `PortServiceMapper`: Known protocol service anomaly classifier.

- **Scoring Engine Models**:
  - `BayesianScorer`: Sequential likelihood ratio updater for multi-feed evidence synthesis.
  - `FeedReliabilityTracker`: Dynamic feed precision tracker with Laplace smoothing.
  - `LogisticSigmoidDecayModel`: Campaign zero-day exploitation life cycle decay model.

- **Interactive Portal & CLI Tools**:
  - Web portal export cards for Elasticsearch, Wazuh, AWS Network Firewall, and Sigma.
  - CLI subcommands: `asn`, `dga-check`, `sigma-gen`, `bayesian`, and `--banner` diagnostics.
  - Indicator taxonomy summary endpoint: `GET /api/v1/indicators/types/summary`.

- **Technical Documentation**:
  - `docs/SIEM_INTEGRATION_GUIDE.md`: Enterprise SIEM/SOAR ingestion guide.
  - `docs/THREAT_FEED_TAXONOMY.md`: Threat intelligence feed taxonomy and reliability matrix.
  - `docs/SCORING_MATH_SPECIFICATION.md`: Mathematical scoring specification and formulas.

### Changed
- Refactored `cti_core/exporters/elastic_exporter.py` for full ECS schema compatibility and stringified source tagging.
- Updated main `README.md` with comprehensive API endpoints, CLI syntax, and documentation references.
- Upgraded test suite coverage to 198 tests with 100% pass rate.
