// Copyright 2026 Gabriel Ignat
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * What blastmap knows about specific scanner rules. Every id and pairing here was checked
 * against the scanners' own check definitions (Trivy's check bundle metadata, Checkov's
 * check sources), by id and title.
 */

/**
 * Trivy names a check "AWS-0092", "AVD-AWS-0092" or, for older Kubernetes checks,
 * "KSV017". All become "AWS-0092" / "KSV-0017".
 */
export function normalizeRuleId(rule: string): string {
  const m = /^(?:AVD-)?(AWS|AZU|GCP|KSV)-?(\d+)$/.exec(rule);
  return m ? `${m[1]}-${(m[2] ?? "").padStart(4, "0")}` : rule;
}

/** Findings that make a resource reachable straight from the internet. */
export const EXPOSES: ReadonlySet<string> = new Set([
  // AWS
  "AWS-0053", "AWS-0086", "AWS-0087", "AWS-0091", "AWS-0092", "AWS-0093", "AWS-0107",
  "CKV_AWS_20", "CKV_AWS_53", "CKV_AWS_54", "CKV_AWS_55", "CKV_AWS_56", "CKV_AWS_57",
  "CKV_AWS_24", "CKV_AWS_25", "CKV_AWS_260", "CKV_AWS_277", // security group open to the world: SSH, RDP, HTTP, any port
  "CKV2_AWS_6",
  "AWS-0180", "CKV_AWS_17", // RDS instance publicly accessible
  // Azure: public blob containers and storage, public databases, open NSG ingress, public IPs
  "AZU-0007", "AZU-0022", "AZU-0029", "AZU-0047", "AZU-0048", "AZU-0050", "AZU-0076",
  "CKV_AZURE_9", "CKV_AZURE_10", "CKV_AZURE_11", "CKV_AZURE_34", "CKV_AZURE_53", "CKV_AZURE_59",
  "CKV_AZURE_68", "CKV_AZURE_113", "CKV_AZURE_143", "CKV_AZURE_190",
  // GCP: public buckets, public Cloud SQL, open firewall ingress, public IPs, public GKE control plane
  "GCP-0001", "GCP-0017", "GCP-0027", "GCP-0031", "GCP-0053", "GCP-0070", "GCP-0071",
  "CKV_GCP_2", "CKV_GCP_3", "CKV_GCP_18", "CKV_GCP_28", "CKV_GCP_40", "CKV_GCP_60",
  "CKV_GCP_102", "CKV_GCP_106", "CKV_GCP_107",
  // Kubernetes: anonymous user bound to a role
  "KSV-0122",
]);

/** Findings that hand an identity or workload far more reach than it needs. */
export const GRANTS: ReadonlySet<string> = new Set([
  // AWS: wildcard IAM
  "AWS-0057", "AWS-0345",
  "CKV_AWS_62", "CKV_AWS_63", "CKV_AWS_286", "CKV_AWS_287", "CKV_AWS_288", "CKV_AWS_289", "CKV_AWS_290", "CKV_AWS_355",
  // Azure: custom subscription owner roles
  "CKV_AZURE_39",
  // GCP: admin service accounts, default service accounts with roles or full scopes
  "GCP-0004", "GCP-0006", "GCP-0008", "GCP-0044",
  "CKV_GCP_30", "CKV_GCP_31", "CKV_GCP_42", "CKV_GCP_46", "CKV_GCP_47", "CKV_GCP_48",
  // Kubernetes: container escapes to the node, and RBAC that hands out the cluster
  "KSV-0001", "KSV-0005", "KSV-0006", "KSV-0008", "KSV-0009", "KSV-0010", "KSV-0017", "KSV-0023",
  "KSV-0041", "KSV-0044", "KSV-0045", "KSV-0050", "KSV-0111",
  "CKV_K8S_16", "CKV_K8S_17", "CKV_K8S_18", "CKV_K8S_19", "CKV_K8S_20", "CKV_K8S_27", "CKV_K8S_39",
  "CKV_K8S_49", "CKV_K8S_157", "CKV_K8S_158",
]);

/** One row per check, as Trivy and Checkov each name it. */
export const EQUIVALENT_RULES: readonly (readonly [string, string])[] = [
  // AWS
  ["AWS-0092", "CKV_AWS_20"], // bucket ACL allows public read
  ["AWS-0086", "CKV_AWS_53"], // block public ACLs
  ["AWS-0087", "CKV_AWS_54"], // block public policy
  ["AWS-0091", "CKV_AWS_55"], // ignore public ACLs
  ["AWS-0093", "CKV_AWS_56"], // restrict public buckets
  ["AWS-0089", "CKV_AWS_18"], // bucket access logging
  ["AWS-0090", "CKV_AWS_21"], // bucket versioning
  ["AWS-0132", "CKV_AWS_145"], // bucket encrypted with a KMS key
  ["AWS-0080", "CKV_AWS_16"], // RDS encryption at rest
  ["AWS-0180", "CKV_AWS_17"], // RDS instance publicly accessible
  ["AWS-0176", "CKV_AWS_161"], // RDS IAM authentication
  ["AWS-0177", "CKV_AWS_293"], // RDS deletion protection
  ["AWS-0133", "CKV_AWS_353"], // RDS performance insights
  ["AWS-0096", "CKV_AWS_27"], // SQS encryption
  ["AWS-0054", "CKV_AWS_2"], // load balancer listener uses HTTPS (not an exposure: an internal one has it too)
  ["AWS-0052", "CKV_AWS_131"], // load balancer drops invalid headers
  // Azure
  ["AZU-0007", "CKV_AZURE_34"], // blob container public access
  ["AZU-0048", "CKV_AZURE_9"], // RDP open to the internet
  ["AZU-0050", "CKV_AZURE_10"], // SSH open to the internet
  // GCP
  ["GCP-0001", "CKV_GCP_28"], // bucket anonymously or publicly accessible
  ["GCP-0053", "CKV_GCP_18"], // GKE control plane public
  ["GCP-0031", "CKV_GCP_40"], // instance has a public IP
  ["GCP-0044", "CKV_GCP_30"], // instance uses the default service account
  ["GCP-0030", "CKV_GCP_32"], // project-wide SSH keys
  ["GCP-0071", "CKV_GCP_2"], // SSH open to the internet
  ["GCP-0070", "CKV_GCP_3"], // RDP open to the internet
  // Kubernetes
  ["KSV-0017", "CKV_K8S_16"], // privileged container
  ["KSV-0001", "CKV_K8S_20"], // allowPrivilegeEscalation
  ["KSV-0008", "CKV_K8S_18"], // host IPC namespace
  ["KSV-0009", "CKV_K8S_19"], // host network namespace
  ["KSV-0010", "CKV_K8S_17"], // host PID namespace
  ["KSV-0005", "CKV_K8S_39"], // SYS_ADMIN capability
  ["KSV-0006", "CKV_K8S_27"], // docker socket mounted
];
