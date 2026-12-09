"""FastAPI router for exporting enforcement feeds (Firewall blocklist, STIX 2.1, DNS RPZ, Snort/Suricata)."""

import json

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from cti_core.database import get_db_session
from cti_core.exporters.aws_network_firewall_exporter import AWSNetworkFirewallExporter
from cti_core.exporters.checkpoint_exporter import CheckPointExporter
from cti_core.exporters.cisco_firepower_exporter import CiscoFirepowerExporter
from cti_core.exporters.cloudflare_exporter import CloudflareWAFExporter
from cti_core.exporters.crowdstrike_exporter import CrowdStrikeExporter
from cti_core.exporters.csv_exporter import CSVExporter
from cti_core.exporters.dns_rpz_exporter import DNSRPZExporter
from cti_core.exporters.elastic_exporter import ElasticExporter
from cti_core.exporters.firewall_blocklist import FirewallBlocklistExporter
from cti_core.exporters.fortinet_exporter import FortinetExporter
from cti_core.exporters.juniper_srx_exporter import JuniperSRXExporter
from cti_core.exporters.cilium_policy_exporter import CiliumPolicyExporter
from cti_core.exporters.okta_zone_exporter import OktaZoneExporter
from cti_core.exporters.istio_policy_exporter import IstioPolicyExporter
from cti_core.exporters.netskope_casb_exporter import NetskopeCASBExporter
from cti_core.exporters.zscaler_zia_exporter import ZscalerZIAExporter
from cti_core.exporters.google_cloud_armor_exporter import GoogleCloudArmorExporter
from cti_core.exporters.calico_policy_exporter import CalicoPolicyExporter
from cti_core.exporters.traefik_middleware_exporter import TraefikMiddlewareExporter
from cti_core.exporters.azure_front_door_waf_exporter import AzureFrontDoorWAFExporter
from cti_core.exporters.auth0_action_threat_guard_exporter import Auth0ActionThreatGuardExporter
from cti_core.exporters.fastly_waf_exporter import FastlyWAFExporter
from cti_core.exporters.akamai_appsec_exporter import AkamaiAppSecExporter
from cti_core.exporters.haproxy_acl_exporter import HAProxyACLExporter
from cti_core.exporters.nginx_geo_deny_exporter import NginxGeoDenyExporter
from cti_core.exporters.imperva_waf_exporter import ImpervaWAFExporter
from cti_core.exporters.chronicle_siem_exporter import ChronicleSIEMExporter
from cti_core.exporters.k8s_network_policy_exporter import K8sNetworkPolicyExporter
from cti_core.exporters.microsoft_sentinel_exporter import MicrosoftSentinelExporter
from cti_core.exporters.misp_exporter import MISPExporter
from cti_core.exporters.palo_alto_edl_exporter import PaloAltoEDLExporter
from cti_core.exporters.rules_exporter import RulesExporter
from cti_core.exporters.sentinelone_exporter import SentinelOneExporter
from cti_core.exporters.sigma_exporter import SigmaExporter
from cti_core.exporters.snort3_exporter import Snort3Exporter
from cti_core.exporters.splunk_lookup_exporter import SplunkLookupExporter
from cti_core.exporters.stix_exporter import STIXExporter
from cti_core.exporters.tanium_exporter import TaniumExporter
from cti_core.exporters.brocade_vyos_exporter import VyOSExporter
from cti_core.exporters.wazuh_exporter import WazuhExporter
from cti_core.exporters.yara_exporter import YARAExporter
from cti_core.exporters.zeek_exporter import ZeekIntelExporter
from cti_core.models.indicator import IndicatorModel

router = APIRouter(prefix="/api/v1/export", tags=["Feed Exports"])


@router.get(
    "/firewall.txt",
    response_class=Response,
    summary="Export Firewall Plaintext IP Blocklist",
    description="Dynamic newline-delimited malicious IP blocklist formatted for iptables, pfSense, Palo Alto EDL, and Fortinet.",
)
async def export_firewall_blocklist(
    min_score: float = Query(70.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream plaintext newline list of high-confidence malicious IPs."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.type.in_(["ipv4", "ipv6"]),
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = FirewallBlocklistExporter.export_plaintext(indicators, min_score=min_score)
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="firewall_blocklist.txt"'},
    )


@router.get(
    "/stix.json",
    response_class=Response,
    summary="Export STIX 2.1 Bundle",
    description="Standardized STIX 2.1 JSON bundle for enterprise SIEM (Splunk, Elastic, Sentinel) and SOAR ingestion.",
)
async def export_stix_bundle(
    min_score: float = Query(50.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream standardized STIX 2.1 JSON bundle."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    bundle_json = STIXExporter.export_json(indicators)
    return Response(
        content=bundle_json,
        media_type="application/vnd.oasis.stix+json; version=2.1",
        headers={"Content-Disposition": 'inline; filename="threat_intel_stix21.json"'},
    )


@router.get(
    "/dns-rpz.zone",
    response_class=Response,
    summary="Export DNS Response Policy Zone (RPZ)",
    description="DNS RPZ zone file for automated DNS sinkholing via BIND 9, Pi-hole, and Unbound.",
)
async def export_dns_rpz(
    min_score: float = Query(70.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    zone_name: str = Query("rpz.threat-intel.local", description="RPZ zone name"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream BIND 9 DNS Response Policy Zone (RPZ) file."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.type == "domain",
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    zone_content = DNSRPZExporter.export_rpz(indicators, zone_name=zone_name, min_score=min_score)
    return Response(
        content=zone_content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="rpz.zone"'},
    )


@router.get(
    "/suricata.rules",
    response_class=Response,
    summary="Export Suricata IDS/IPS Rules",
    description="Suricata rule file generating alerts and drops for outbound C2 traffic and malicious TLS SNI handshakes.",
)
async def export_suricata_rules(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Suricata IDS/IPS alert rules."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    rules = RulesExporter.export_suricata(indicators, min_score=min_score)
    return Response(
        content=rules,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="suricata.rules"'},
    )


@router.get(
    "/snort.rules",
    response_class=Response,
    summary="Export Snort IDS/IPS Rules",
    description="Snort rule file detecting outbound connections to scored malicious indicators.",
)
async def export_snort_rules(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Snort IDS/IPS alert rules."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    rules = RulesExporter.export_snort(indicators, min_score=min_score)
    return Response(
        content=rules,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="snort.rules"'},
    )


@router.get(
    "/zeek.intel",
    response_class=Response,
    summary="Export Zeek (Bro) Intelligence Feed",
    description="Zeek Intelligence Framework tab-delimited intel file for network security monitoring.",
)
async def export_zeek_intel(
    min_score: float = Query(70.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Zeek Intelligence Framework table."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    intel_text = ZeekIntelExporter.export_intel(indicators, min_score=min_score)
    return Response(
        content=intel_text,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="zeek.intel"'},
    )


@router.get(
    "/checkpoint.txt",
    response_class=Response,
    summary="Export Check Point Custom Intelligence Feed",
    description="Check Point Security Gateway external feed blocklist formatted with drop actions.",
)
async def export_checkpoint_feed(
    min_score: float = Query(70.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Check Point Security Gateway formatted feed."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = CheckPointExporter.export(indicators, min_score=min_score)
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="checkpoint_feed.txt"'},
    )


@router.get(
    "/fortinet.txt",
    response_class=Response,
    summary="Export Fortinet FortiGate External Threat Feed",
    description="Fortinet FortiOS threat feed format for external blocklist fabric connector.",
)
async def export_fortinet_feed(
    min_score: float = Query(70.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Fortinet FortiGate external threat feed."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = FortinetExporter.export(indicators, min_score=min_score)
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="fortinet_feed.txt"'},
    )


@router.get(
    "/cloudflare.json",
    response_class=Response,
    summary="Export Cloudflare WAF IP Access Rules",
    description="Cloudflare API JSON payload for automated IP access rule creation and WAF blocking.",
)
async def export_cloudflare_rules(
    min_score: float = Query(80.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Cloudflare WAF IP access rules JSON array."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.type.in_(["ipv4", "ipv6"]),
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = CloudflareWAFExporter.export_json(indicators, min_score=min_score)
    return Response(
        content=content,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="cloudflare_waf_rules.json"'},
    )


@router.get(
    "/misp.json",
    response_class=Response,
    summary="Export MISP Event JSON Package",
    description="Standard MISP format event containing mapped IoC attributes for threat sharing communities.",
)
async def export_misp_event(
    min_score: float = Query(70.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream MISP Event JSON bundle."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    misp_payload = MISPExporter.export_event(indicators, min_score=min_score)
    return Response(
        content=json.dumps(misp_payload, indent=2),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="misp_event.json"'},
    )


@router.get(
    "/yara.yar",
    response_class=Response,
    summary="Export YARA File Hash Detection Rules",
    description="Generated YARA ruleset detecting identified cryptographic file hashes (SHA256, MD5, SHA1).",
)
async def export_yara_rules(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream YARA rule definition file."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.type.in_(["sha256", "sha1", "md5"]),
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    rules = YARAExporter.export_rules(indicators, min_score=min_score)
    return Response(
        content=rules,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="sentinel_hashes.yar"'},
    )


@router.get(
    "/indicators.csv",
    response_class=Response,
    summary="Export Indicators CSV / TSV Report",
    description="Standard tabular CSV or TSV threat export for spreadsheet analysis, Splunk lookup tables, and SIEMs.",
)
async def export_indicators_csv(
    min_score: float = Query(0.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    delimiter: str = Query(",", description="Delimiter character (',' or '\t')"),
    exclude_whitelisted: bool = Query(True, description="Filter out whitelisted indicators"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream CSV/TSV indicator table."""
    stmt = (
        select(IndicatorModel)
        .where(IndicatorModel.confidence_score >= min_score)
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    csv_data = CSVExporter.export(
        indicators,
        delimiter=delimiter,
        min_score=min_score,
        exclude_whitelisted=exclude_whitelisted,
    )
    return Response(
        content=csv_data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="indicators_export.csv"'},
    )


@router.get(
    "/elastic.ndjson",
    response_class=Response,
    summary="Export Elasticsearch Bulk NDJSON Threat Feed",
    description="Bulk newline-delimited JSON for direct ingestion into Elasticsearch and OpenSearch indices.",
)
async def export_elastic_ndjson(
    min_score: float = Query(70.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    index_name: str = Query("threat-intel-indicators", description="Target index name"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Elasticsearch bulk NDJSON feed."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = ElasticExporter.export_bulk_ndjson(indicators, index_name=index_name, min_score=min_score)
    return Response(
        content=content,
        media_type="application/x-ndjson; charset=utf-8",
        headers={"Content-Disposition": f'inline; filename="{index_name}.ndjson"'},
    )


@router.get(
    "/wazuh.cdb",
    response_class=Response,
    summary="Export Wazuh SIEM CDB Threat List",
    description="Wazuh constant database (CDB) list format (key:value) for instant rule engine lookups.",
)
async def export_wazuh_cdb(
    min_score: float = Query(70.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Wazuh SIEM CDB list."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = WazuhExporter.export_cdb(indicators, min_score=min_score)
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="sentinel_threats.cdb"'},
    )


@router.get(
    "/aws-firewall.json",
    response_class=Response,
    summary="Export AWS Network Firewall Rule Group",
    description="AWS Network Firewall stateful IP drop rule group JSON specification.",
)
async def export_aws_network_firewall(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    rule_group_name: str = Query("Sentinel-CTI-Blocklist", description="Rule group name"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream AWS Network Firewall rule group definition."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.type.in_(["ipv4", "ipv6"]),
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    rule_group = AWSNetworkFirewallExporter.export_rule_group(
        indicators, rule_group_name=rule_group_name, min_score=min_score
    )
    return Response(
        content=json.dumps(rule_group, indent=2),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'inline; filename="{rule_group_name}.json"'},
    )


@router.get(
    "/sigma.yml",
    response_class=Response,
    summary="Export Sigma Generic Detection Rules",
    description="Vendor-neutral Sigma rule detecting network connection attempts to malicious IPs and domains.",
)
async def export_sigma_rule(
    min_score: float = Query(80.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    title: str = Query("Sentinel CTI Malicious Indicators Detection", description="Rule title"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Sigma YAML rule."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    rule_yaml = SigmaExporter.generate_network_rule(indicators, title=title, min_score=min_score)
    return Response(
        content=rule_yaml,
        media_type="text/yaml; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="sentinel_threats.yml"'},
    )


@router.get(
    "/sentinelone.s1ql",
    response_class=Response,
    summary="Export SentinelOne Deep Visibility S1QL Query",
    description="SentinelOne S1QL Deep Visibility hunting query for enterprise endpoint telemetry.",
)
async def export_sentinelone_s1ql(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream SentinelOne S1QL hunting query."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    s1ql = SentinelOneExporter.export_query(indicators, min_score=min_score)
    return Response(
        content=s1ql,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="sentinelone_hunting.s1ql"'},
    )


@router.get(
    "/kql.txt",
    response_class=Response,
    summary="Export Microsoft Sentinel KQL Hunting Queries",
    description="Kusto Query Language (KQL) hunting queries for Microsoft Sentinel and Defender for Endpoint.",
)
async def export_sentinel_kql(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Microsoft Sentinel KQL queries."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    kql = MicrosoftSentinelExporter.export_kql(indicators, min_score=min_score)
    return Response(
        content=kql,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="sentinel_hunting.kql"'},
    )


@router.get(
    "/crowdstrike.csv",
    response_class=Response,
    summary="Export CrowdStrike Falcon Custom IOC CSV",
    description="CrowdStrike Falcon Custom IOC CSV schema for direct API or portal batch ingestion.",
)
async def export_crowdstrike_csv(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream CrowdStrike Falcon Custom IOC CSV."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    csv_data = CrowdStrikeExporter.export(indicators, min_score=min_score)
    return Response(
        content=csv_data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="crowdstrike_iocs.csv"'},
    )


@router.get(
    "/splunk.csv",
    response_class=Response,
    summary="Export Splunk ES Threat Intelligence Lookup Table",
    description="Splunk Enterprise Security compliant CSV lookup table with threat keys and weights.",
)
async def export_splunk_csv(
    min_score: float = Query(65.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Splunk Enterprise Security threat lookup CSV."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    csv_data = SplunkLookupExporter.export_csv(indicators, min_score=min_score)
    return Response(
        content=csv_data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="splunk_threat_intel.csv"'},
    )


@router.get(
    "/palo-alto-edl.txt",
    response_class=Response,
    summary="Export Palo Alto PAN-OS External Dynamic List (EDL)",
    description="Palo Alto PAN-OS compatible newline-separated External Dynamic List for IP blocking.",
)
async def export_palo_alto_edl(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Palo Alto EDL IP list."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.type.in_(["ipv4", "ipv6"]),
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = PaloAltoEDLExporter.export_ip_edl(indicators, min_score=min_score)
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="pan_os_edl.txt"'},
    )


@router.get(
    "/tanium.json",
    response_class=Response,
    summary="Export Tanium Threat Response IOC Package",
    description="JSON definition formatted for Tanium Threat Response endpoint scanning.",
)
async def export_tanium_package(
    min_score: float = Query(70.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    package_name: str = Query("Sentinel-Threat-Response-Package", description="Tanium package name"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Tanium Threat Response package JSON."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    pkg_json = TaniumExporter.export_json(indicators, package_name=package_name, min_score=min_score)
    return Response(
        content=pkg_json,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'inline; filename="{package_name}.json"'},
    )


@router.get(
    "/snort3.rules",
    response_class=Response,
    summary="Export Snort 3 Modern IPS Ruleset",
    description="Modern Snort 3 syntax rule definitions for inline automated threat rejection.",
)
async def export_snort3_rules(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Snort 3 modern IPS rules."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    rules = Snort3Exporter.export_rules(indicators, min_score=min_score)
    return Response(
        content=rules,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="snort3_sentinel.rules"'},
    )


@router.get(
    "/vyos.sh",
    response_class=Response,
    summary="Export VyOS Firewall Address-Group Script",
    description="Shell configuration script generating VyOS firewall address-group rules for automated drops.",
)
async def export_vyos_script(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    group_name: str = Query("SENTINEL_DROP_GROUP", description="VyOS firewall address-group name"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream VyOS configuration shell script."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    script = VyOSExporter.export_cli_script(indicators, group_name=group_name, min_score=min_score)
    return Response(
        content=script,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'inline; filename="{group_name.lower()}.sh"'},
    )


@router.get(
    "/cisco-firepower.json",
    response_class=Response,
    summary="Export Cisco Firepower FMC Network Objects JSON",
    description="Bulk Network and Host Objects JSON formatted for Cisco Firepower Management Center (FMC) REST API.",
)
async def export_cisco_firepower(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Cisco Firepower FMC Network Objects payload."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = CiscoFirepowerExporter.export_fmc_objects(indicators, min_score=min_score)
    return Response(
        content=content,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="cisco_firepower_objects.json"'},
    )


@router.get(
    "/juniper-srx.set",
    response_class=Response,
    summary="Export Juniper Junos SRX Address-Book Set Script",
    description="Junos CLI set commands configuring address-book addresses and address-set for untrust zone drops.",
)
async def export_juniper_srx(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    zone_name: str = Query("untrust", description="Junos security zone name"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Juniper Junos SRX set commands."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = JuniperSRXExporter.export_set_commands(indicators, zone_name=zone_name, min_score=min_score)
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="juniper_srx.set"'},
    )


@router.get(
    "/k8s-policy.yaml",
    response_class=Response,
    summary="Export Kubernetes NetworkPolicy YAML",
    description="Kubernetes NetworkPolicy egress restriction manifest denying egress to high-confidence threat IPs.",
)
async def export_k8s_policy(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    namespace: str = Query("default", description="Kubernetes namespace"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Kubernetes NetworkPolicy YAML manifest."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = K8sNetworkPolicyExporter.export_yaml_manifest(indicators, namespace=namespace, min_score=min_score)
    return Response(
        content=content,
        media_type="text/yaml; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="k8s_threat_egress_policy.yaml"'},
    )


@router.get(
    "/istio-policy.yaml",
    response_class=Response,
    summary="Export Istio AuthorizationPolicy YAML",
    description="Istio Service Mesh AuthorizationPolicy DENY manifest restricting communication with threat IPs.",
)
async def export_istio_policy(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    namespace: str = Query("istio-system", description="Istio service mesh namespace"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Istio AuthorizationPolicy YAML manifest."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = IstioPolicyExporter.export_yaml_manifest(indicators, namespace=namespace, min_score=min_score)
    return Response(
        content=content,
        media_type="text/yaml; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="istio_threat_policy.yaml"'},
    )


@router.get(
    "/cilium-policy.yaml",
    response_class=Response,
    summary="Export Cilium eBPF NetworkPolicy YAML",
    description="Cilium eBPF NetworkPolicy L3/L4 egress denial manifest restricting communication with threat IPs.",
)
async def export_cilium_policy(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    namespace: str = Query("production", description="Kubernetes namespace"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Cilium NetworkPolicy YAML manifest."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = CiliumPolicyExporter.export_yaml_manifest(indicators, namespace=namespace, min_score=min_score)
    return Response(
        content=content,
        media_type="text/yaml; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="cilium_threat_policy.yaml"'},
    )


@router.get(
    "/okta-zone.json",
    response_class=Response,
    summary="Export Okta Identity Network Zone JSON",
    description="Okta Identity Cloud Network Zone IP blocklist payload restricting unauthorized identity access.",
)
async def export_okta_zone(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    zone_name: str = Query("Sentinel-Threat-Actors-Blocklist", description="Okta network zone name"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Okta Network Zone JSON payload."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = OktaZoneExporter.export_zone_json(indicators, zone_name=zone_name, min_score=min_score)
    return Response(
        content=content,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="okta_network_zone.json"'},
    )


@router.get(
    "/netskope-casb.json",
    response_class=Response,
    summary="Export Netskope CASB & SWG URL/IP List JSON",
    description="Netskope REST API v2 custom URL and IP blocklist payload for SASE and CASB policy enforcement.",
)
async def export_netskope_casb(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    list_name: str = Query("Sentinel-CTI-Block-List", description="Netskope custom list name"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Netskope CASB custom URL/IP list JSON payload."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = NetskopeCASBExporter.export_url_list_json(indicators, list_name=list_name, min_score=min_score)
    return Response(
        content=content,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="netskope_casb_list.json"'},
    )


@router.get(
    "/zscaler-zia.json",
    response_class=Response,
    summary="Export Zscaler Internet Access (ZIA) Custom Category JSON",
    description="Zscaler ZIA Secure Web Gateway custom URL and IP destination category JSON payload.",
)
async def export_zscaler_zia(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    category_id: str = Query("CUSTOM_01", description="Zscaler ZIA custom category ID"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Zscaler ZIA custom URL category JSON payload."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = ZscalerZIAExporter.export_zia_category_json(indicators, category_id=category_id, min_score=min_score)
    return Response(
        content=content,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="zscaler_zia_category.json"'},
    )


@router.get(
    "/cloud-armor.json",
    response_class=Response,
    summary="Export Google Cloud Armor Security Policy JSON",
    description="Google Cloud Armor edge WAF security policy rules denying high-confidence threat IPs.",
)
async def export_google_cloud_armor(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    policy_name: str = Query("sentinel-cloud-armor-blocklist", description="Cloud Armor policy name"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Google Cloud Armor WAF policy JSON payload."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = GoogleCloudArmorExporter.export_policy_json(indicators, policy_name=policy_name, min_score=min_score)
    return Response(
        content=content,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="google_cloud_armor_policy.json"'},
    )


@router.get(
    "/calico-policy.yaml",
    response_class=Response,
    summary="Export Project Calico GlobalNetworkPolicy YAML",
    description="Project Calico v3 GlobalNetworkPolicy YAML manifest enforcing cluster-wide ingress and egress denial.",
)
async def export_calico_policy(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    policy_name: str = Query("sentinel-calico-deny-threat-feeds", description="Calico policy name"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Project Calico GlobalNetworkPolicy YAML manifest."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = CalicoPolicyExporter.export_yaml_manifest(indicators, policy_name=policy_name, min_score=min_score)
    return Response(
        content=content,
        media_type="text/yaml; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="calico_global_policy.yaml"'},
    )

@router.get(
    "/traefik-middleware.yaml",
    response_class=Response,
    summary="Export Traefik IngressRoute Middleware YAML",
    description="Traefik v1alpha1 Middleware manifest with IP blocklist plugin configuration.",
)
async def export_traefik_middleware(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    namespace: str = Query("traefik-system", description="Traefik namespace"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Traefik Middleware YAML manifest."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = TraefikMiddlewareExporter.export_yaml_manifest(indicators, namespace=namespace, min_score=min_score)
    return Response(
        content=content,
        media_type="text/yaml; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="traefik_middleware.yaml"'},
    )


@router.get(
    "/azure-front-door.json",
    response_class=Response,
    summary="Export Azure Front Door (AFD) WAF Custom Rules JSON",
    description="Azure Front Door WAF custom IP Match rule policy payload.",
)
async def export_azure_front_door(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    policy_name: str = Query("SentinelFrontDoorWAFPolicy", description="Azure Front Door WAF policy name"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Azure Front Door WAF custom rules JSON payload."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = AzureFrontDoorWAFExporter.export_waf_rules_json(indicators, policy_name=policy_name, min_score=min_score)
    return Response(
        content=content,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="azure_front_door_waf.json"'},
    )


@router.get(
    "/auth0-action.js",
    response_class=Response,
    summary="Export Auth0 Post-Login Action JavaScript",
    description="Auth0 Post-Login Actions code snippet enforcing IP threat blocklist.",
)
async def export_auth0_action(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    action_name: str = Query("sentinel-threat-guard-action", description="Auth0 action name"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Auth0 Post-Login Action JavaScript."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = Auth0ActionThreatGuardExporter.export_action_javascript(indicators, action_name=action_name, min_score=min_score)
    return Response(
        content=content,
        media_type="application/javascript; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="auth0_action.js"'},
    )

@router.get(
    "/fastly-waf.json",
    response_class=Response,
    summary="Export Fastly Next-Gen WAF Edge ACL JSON",
    description="Fastly Next-Gen WAF / Signal Sciences Edge ACL batch JSON payload.",
)
async def export_fastly_waf(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    acl_name: str = Query("sentinel_threat_blocklist", description="Fastly Edge ACL name"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Fastly Next-Gen WAF Edge ACL JSON."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = FastlyWAFExporter.export_acl_json(indicators, acl_name=acl_name, min_score=min_score)
    return Response(
        content=content,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="fastly_waf_acl.json"'},
    )


@router.get(
    "/akamai-appsec.json",
    response_class=Response,
    summary="Export Akamai Edge Network List JSON",
    description="Akamai Network Lists v2 IP blocklist JSON payload.",
)
async def export_akamai_appsec(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    list_name: str = Query("SENTINEL_CTI_BLOCKLIST", description="Akamai Network List name"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Akamai AppSec Network List JSON."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = AkamaiAppSecExporter.export_network_list_json(indicators, list_name=list_name, min_score=min_score)
    return Response(
        content=content,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="akamai_network_list.json"'},
    )


@router.get(
    "/haproxy-acl.map",
    response_class=Response,
    summary="Export HAProxy Edge ACL Map",
    description="HAProxy layer-4/7 ACL map file for automated perimeter drop enforcement.",
)
async def export_haproxy_acl(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream HAProxy ACL map file."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = HAProxyACLExporter.export_acl_map(indicators, min_score=min_score)
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="haproxy_sentinel.map"'},
    )


@router.get(
    "/nginx-geo.conf",
    response_class=Response,
    summary="Export NGINX Geo Perimeter Blocklist",
    description="NGINX ngx_http_geo_module blocklist configuration snippet.",
)
async def export_nginx_geo(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream NGINX geo deny configuration."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = NginxGeoDenyExporter.export_nginx_geo_conf(indicators, min_score=min_score)
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="nginx_sentinel_geo.conf"'},
    )


@router.get(
    "/imperva-waf.json",
    response_class=Response,
    summary="Export Imperva Cloud WAF ACL Policy JSON",
    description="Imperva Cloud WAF / Incapsula IP and URL block policy JSON.",
)
async def export_imperva_waf(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    policy_name: str = Query("Sentinel-Imperva-Threat-ACL", description="Imperva ACL policy name"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Imperva Cloud WAF policy JSON."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = ImpervaWAFExporter.export_waf_policy_json(indicators, policy_name=policy_name, min_score=min_score)
    return Response(
        content=content,
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="imperva_waf_policy.json"'},
    )


@router.get(
    "/chronicle-siem.txt",
    response_class=Response,
    summary="Export Google Chronicle SIEM Reference List",
    description="Google Security Operations (Chronicle) Reference List for YARA-L UDM rules.",
)
async def export_chronicle_siem(
    min_score: float = Query(75.0, ge=0.0, le=100.0, description="Minimum confidence score threshold"),
    list_name: str = Query("sentinel_high_risk_iocs", description="Chronicle Reference List name"),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Stream Google Chronicle SIEM Reference List."""
    stmt = (
        select(IndicatorModel)
        .where(
            IndicatorModel.is_whitelisted.is_(False),
            IndicatorModel.confidence_score >= min_score,
        )
        .order_by(IndicatorModel.confidence_score.desc())
    )
    result = await session.execute(stmt)
    indicators = result.scalars().all()

    content = ChronicleSIEMExporter.export_reference_list(indicators, list_name=list_name, min_score=min_score)
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="chronicle_reference_list.txt"'},
    )