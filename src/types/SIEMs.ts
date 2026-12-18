import splunk_svg from "@/images/splunk.svg";
import elasticsearch_svg from "@/images/elasticsearch.svg";
import loki_svg from "@/images/grafana.svg";
import quickwit from "@/images/quickwit.svg";
import kql from "@/images/kql.svg";
import secops from "@/images/secops.svg";
import crowdstrike from "@/images/crowdstrike.svg";
import panther from "@/images/panther.svg";
import cloudflare from "@/images/cloudflare.svg";
import {DEFAULT_SIGMA_TARGETS} from "@northsh/pysigma-node/targets";
import type {SigmaTarget} from "@northsh/pysigma-node";

export type Siem = {
    id: string;
    name: string;
    icon: string | null;
    company?: string;
    colorClass?: string;
    backend?: string;
    correlation?: boolean;
};

/**
 * Single array of all supported SIEMs with their details
 */
export const supportedSiems: Array<Siem> = [
    {
        id: "splunk",
        name: "Splunk",
        icon: splunk_svg,
        company: "Splunk",
        colorClass: "text-[#74B036]!",
        backend: "pysigma-backend-splunk",
        correlation: true,
    },
    {
        id: "esql",
        name: "ES | QL",
        icon: elasticsearch_svg,
        company: "Elasticsearch",
        colorClass: "text-[#23BBB1]!",
        backend: "pysigma-backend-elasticsearch",
        correlation: true,
    },
    {
        id: "lucene",
        name: "Lucene",
        icon: elasticsearch_svg,
        company: "Elasticsearch",
        colorClass: "text-[#23BBB1]!",
        backend: "pysigma-backend-elasticsearch",
    },
    {
        id: "eql",
        name: "EQL",
        icon: elasticsearch_svg,
        company: "Elasticsearch",
        colorClass: "text-[#23BBB1]!",
        backend: "pysigma-backend-elasticsearch",
    },
    {
        id: "loki",
        name: "Loki",
        icon: loki_svg,
        company: "Grafana",
        colorClass: "text-[#F49D2A]!",
        backend: "pysigma-backend-loki",
        correlation: true,
    },
    {id: "carbon_black", name: "Carbon Black", icon: null, backend: "pysigma-backend-carbonblack"},
    {
        id: "log_scale",
        name: "CrowdStrike Logscale",
        icon: crowdstrike,
        backend: "pysigma-backend-crowdstrike",
    },
    {id: "datadog", name: "DataDog", icon: null, backend: "pysigma-backend-datadog"},
    {id: "kusto", name: "KQL (Kusto)", icon: kql, backend: "pysigma-backend-kusto"},
    {id: "net_witness", name: "NetWitness", icon: null, backend: "pysigma-backend-netwitness"},
    {id: "opensearch", name: "OpenSearch", icon: null, backend: "pysigma-backend-opensearch", correlation: true},
    {id: "panther", name: "Panther", icon: panther, backend: "pysigma-backend-panther"},
    {id: "quickwit", name: "QuickWit", icon: quickwit, backend: "pysigma-backend-quickwit"},
    {id: "secops", name: "Google SecOps", icon: secops, backend: "pysigma-backend-secops"},
    {id: "sentinel_one", name: "Sentinel One", icon: null, backend: "pysigma-backend-sentinelone"},
    {
        id: "sqlite",
        name: "SQLite",
        icon: null,
        backend: "pysigma-backend-sqlite",
        correlation: true,
    },
    {id: "surreal_ql", name: "SurrealQL", icon: null, backend: "pysigma-backend-surrealql"},
    {id: "uberagent", name: "uberAgent", icon: null, backend: "pysigma-backend-uberagent"},
    {id: "athena", name: "Amazon Athena", icon: null, backend: "pysigma-backend-athena"},
    {id: "clickhouse", name: "ClickHouse", icon: null, backend: "pysigma-backend-clickhouse"},
    {id: "cortex_xdr", name: "Cortex XDR", icon: null, backend: "pysigma-backend-cortexxdr"},
    {id: "databricks", name: "Databricks", icon: null, backend: "pysigma-backend-databricks"},
    {id: "insight_idr", name: "Rapid7 InsightIDR", icon: null, backend: "pysigma-backend-insightidr"},
    {id: "logpoint", name: "LogPoint", icon: null, backend: "pysigma-backend-logpoint"},
    {id: "openobserve", name: "OpenObserve", icon: null, backend: "pysigma-backend-openobserve"},
    {id: "sentinel_one_pq", name: "Sentinel One PowerQuery", icon: null, backend: "pysigma-backend-sentinelone-pq"},
    {id: "sumologic_cse", name: "Sumo Logic CSE", icon: null, backend: "pysigma-backend-sumologic"},
    {id: "tenzir", name: "Tenzir (TQL)", icon: null, backend: "pysigma-backend-tenzir"},
    {id: "trellix_helix", name: "Trellix Helix", icon: null, backend: "pysigma-backend-trellix-helix"},
    {id: "victoria_logs", name: "VictoriaLogs", icon: null, backend: "pysigma-backend-victorialogs"},
    {
        id: "cloudflare",
        name: "Cloudflare WAF",
        icon: cloudflare,
        company: "Cloudflare",
        colorClass: "text-[#F38020]!",
        backend: "pysigma-backend-cloudflare",
    },
];

/**
 * The output format a target opens with, when it is not the backend's "default".
 * Cloudflare WAF rules are deployed with Terraform, so its target starts there.
 */
export const DEFAULT_OUTPUT_FORMATS: Record<string, string> = {
    cloudflare: "terraform",
};

/**
 * Conversion targets offered in the UI. Backend packages, version pins and the
 * pySigma stack each backend runs on come from @northsh/pysigma-node's
 * registry (the single source of truth); only the display name is the app's.
 */
export const SIGMA_TARGETS: Map<string, SigmaTarget> = new Map(
    supportedSiems.flatMap((siem): [string, SigmaTarget][] => {
        const target = DEFAULT_SIGMA_TARGETS.get(siem.id);
        return target ? [[siem.id, {...target, title: siem.name}]] : [];
    }),
);
