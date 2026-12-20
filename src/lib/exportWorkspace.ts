import JSZip from "jszip";
import { SIGMA_TARGETS, supportedSiems } from "@/types/SIEMs";
import type { FileItem } from "@/types/types";
import { download } from "@/lib/bulkExport";

/** A file name safe in a zip on every OS, without path separators. */
function zipName(name: string): string {
  // eslint-disable-next-line no-control-regex
  return name.replace(/[\\/:*?"<>|\x00-\x1f]+/g, "_").replace(/^[\s.]+|[\s.]+$/g, "") || "file";
}

/** Folder of each file type: correlation rules go with the rules they refer to, so `sigma convert ./rules` finds both. */
const FOLDERS: Record<FileItem["type"], string> = {
  sigma: "rules",
  correlation: "rules",
  pipeline: "pipelines",
  filter: "filters",
  test: "tests",
  vm: "vms",
};

/**
 * The workspace's files in a zip laid out for sigma-cli, with a README for
 * the selected SIEM.
 */
export function workspaceZip(files: FileItem[], selectedSiemId?: string, extra: { path: string; content: string }[] = []): JSZip {
  const zip = new JSZip();
  // The three sigma-cli folders are always there; tests/ and vms/ only when the workspace has such files
  for (const folder of ["rules", "pipelines", "filters"]) zip.folder(folder);

  // Names in use per folder, lower case: one file on case-insensitive file systems
  const used = new Set<string>();
  for (const file of files) {
    const folder = FOLDERS[file.type] ?? "";
    const base = zipName(file.name);
    let name = base;
    for (let n = 1; used.has(`${folder}/${name}`.toLowerCase()); n++) name = `${base}_${n}`;
    used.add(`${folder}/${name}`.toLowerCase());
    zip.file(`${folder ? `${folder}/` : ""}${name}.yaml`, file.content);
  }

  // Lab runs: each test step's recorded events and a script that replays them with sigma match
  for (const file of extra) zip.file(file.path, file.content);

  zip.file("README.md", workspaceReadme(selectedSiemId) + (extra.length ? LAB_README : ""));
  return zip;
}

const LAB_README = `
## Lab tests

\`tests/<test>.yaml\` holds each test's commands. \`tests/<test>/step-<n>.<log source>.ndjson\` holds the events
that step logged in the lab's Linux VM, one file per log source the rules read. \`check.sh\` runs \`sigma match\`
on every events file and compares the result with the lab's:

\`\`\`bash
sh check.sh
\`\`\`
`;

/** Download the workspace as a zip (see `workspaceZip`). `extra` adds files by path, such as the lab's recorded events. */
export function exportWorkspace(files: FileItem[], selectedSiemId?: string, extra: { path: string; content: string }[] = []): void {
  if (!files.length) return;
  workspaceZip(files, selectedSiemId, extra)
    .generateAsync({ type: "blob" })
    .then((content) => download(content, "detection_studio_export.zip", "application/zip"));
}

/** The README of an export, for the selected SIEM. */
export function workspaceReadme(selectedSiemId?: string): string {
  // Create the dynamic README.md content based on the selected SIEM
  const generateReadme = () => {
    // Find the selected SIEM details from the imported types
    const siemDetails = supportedSiems.find((siem) => siem.id === selectedSiemId);

    const backendPlugin = siemDetails?.backend || "<backend>";
    // A target missing from the list is still named; with none, the text stays generic
    const siemLabel = siemDetails?.name || selectedSiemId || "your SIEM";
    // sigma-cli's --target takes the pySigma plugin name, which can differ
    // from the app's id (OpenSearch registers `opensearch_lucene`).
    const target = selectedSiemId ? SIGMA_TARGETS.get(selectedSiemId) : undefined;
    const targetId = target?.plugin ?? siemDetails?.id ?? "<target>";

    return `# Detection Studio Export

This archive contains Sigma rules and configurations exported from Detection Studio.

## Directory Structure

- \`rules/\`: Contains Sigma detection rules
- \`pipelines/\`: Contains Sigma pipeline configurations
- \`filters/\`: Contains Sigma filter configurations

## Usage with Sigma CLI

To use these files with the Sigma CLI tool, you need to:

1. Install Sigma CLI:
   \`\`\`bash
   pip3 install sigma-cli
   \`\`\`

2. Install the appropriate backend plugin for your SIEM:
   \`\`\`bash
   sigma plugin install ${backendPlugin}
   \`\`\`

   You can view all available backends with \`sigma plugin list\`.

3. Convert the rules to your SIEM format:
   \`\`\`bash
   sigma convert \\
       --target ${targetId} \\
       --filter ./filters/ \\
       --pipeline ./pipelines/ \\
       ./rules
   \`\`\`

## Specific Instructions for ${siemLabel}

${generateSiemSpecificInstructions(selectedSiemId, siemLabel)}

Visit https://sigmahq.io for more information about Sigma and its capabilities.
`;
  };

  // Helper function to generate SIEM-specific instructions
  const generateSiemSpecificInstructions = (siemId: string | undefined, name: string) => {
    // Add specific instructions based on the SIEM type
    switch (siemId) {
      case "splunk":
        return `### For Splunk
- The converted queries will be in Splunk Processing Language (SPL) format
- You can paste these directly into your Splunk search bar
- For best results, use the Splunk Enterprise Security Content Update (ESCU) field mappings`;

      case "esql":
      case "lucene":
      case "eql":
        return `### For Elasticsearch
- The converted queries will be in ${siemId.toUpperCase()} format
- You can use these queries in Kibana or directly with the Elasticsearch API
- Consider using Elastic Security for additional integration capabilities`;

      case "loki":
        return `### For Grafana Loki
- The converted queries will be in LogQL format
- You can use these in Grafana dashboards with Loki datasources
- For optimal performance, ensure your Loki deployment has appropriate index configurations`;

      default:
        return `### For ${name}
- The converted queries will be specific to your ${siemId ? `${name} ` : ""}environment
- Refer to your SIEM's documentation for best practices when importing these queries
- Consider testing in a development environment before deploying to production`;
    }
  };

  return generateReadme();
}
