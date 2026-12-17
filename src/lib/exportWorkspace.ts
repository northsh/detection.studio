import JSZip from "jszip";
import { SIGMA_TARGETS, supportedSiems } from "@/types/SIEMs";
import type { FileItem } from "@/types/types";

/**
 * Download the workspace's files as a zip laid out for sigma-cli, with a
 * README for the selected SIEM.
 */
export function exportWorkspace(files: FileItem[], selectedSiemId?: string): void {
    if (!files.length) return;

    const zip = new JSZip();

    // Create folders for different file types
    const rulesFolder = zip.folder("rules")!;
    const configFolder = zip.folder("config")!;
    const filtersFolder = zip.folder("filters")!;

    // Track file names to handle duplicates
    const fileNameCounts: Record<string, number> = {};

    // Add all files to the zip archive
    files.forEach(file => {
        // All files will have .yaml extension
        const extension = '.yaml';

        // Count occurrences of file names to handle duplicates
        const baseFileName = file.name;
        fileNameCounts[baseFileName] = (fileNameCounts[baseFileName] || 0) + 1;

        // For duplicate file names, add a suffix
        const fileName = fileNameCounts[baseFileName] > 1
            ? `${baseFileName}_${fileNameCounts[baseFileName] - 1}${extension}`
            : `${baseFileName}${extension}`;

        // Add file to the appropriate folder based on type
        if (file.type === 'sigma') {
            rulesFolder.file(fileName, file.content);
        } else if (file.type === 'pipeline') {
            configFolder.file(fileName, file.content);
        } else if (file.type === 'filter') {
            filtersFolder.file(fileName, file.content);
        } else {
            // Default for correlation or any other types
            zip.file(fileName, file.content);
        }
    });

    // Create the dynamic README.md content based on the selected SIEM
    const generateReadme = () => {
        // Get the currently selected SIEM
        
        // Find the selected SIEM details from the imported types
        const siemDetails = supportedSiems.find(siem => siem.id === selectedSiemId);

        const backendPlugin = siemDetails?.backend || '<backend>';
        const targetName = siemDetails?.name || '<target>';
        // sigma-cli's --target takes the pySigma plugin name, which can differ
        // from the app's id (OpenSearch registers `opensearch_lucene`).
        const target = selectedSiemId ? SIGMA_TARGETS.get(selectedSiemId) : undefined;
        const targetId = target?.plugin ?? siemDetails?.id ?? '<target>';

        return `# Detection Studio Export

This archive contains Sigma rules and configurations exported from Detection Studio.

## Directory Structure

- \`rules/\`: Contains Sigma detection rules
- \`config/\`: Contains Sigma pipeline configurations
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
       --pipeline ./config/ \\
       ./rules
   \`\`\`

## Specific Instructions for ${targetName}

${generateSiemSpecificInstructions(siemDetails?.id)}

Visit https://sigmahq.io for more information about Sigma and its capabilities.
`;
    };

    // Helper function to generate SIEM-specific instructions
    const generateSiemSpecificInstructions = (siemId?: string) => {
        // Add specific instructions based on the SIEM type
        switch (siemId) {
            case 'splunk':
                return `### For Splunk
- The converted queries will be in Splunk Processing Language (SPL) format
- You can paste these directly into your Splunk search bar
- For best results, use the Splunk Enterprise Security Content Update (ESCU) field mappings`;

            case 'esql':
            case 'lucene':
            case 'eql':
                return `### For Elasticsearch
- The converted queries will be in ${siemId.toUpperCase()} format
- You can use these queries in Kibana or directly with the Elasticsearch API
- Consider using Elastic Security for additional integration capabilities`;

            case 'loki':
                return `### For Grafana Loki
- The converted queries will be in LogQL format
- You can use these in Grafana dashboards with Loki datasources
- For optimal performance, ensure your Loki deployment has appropriate index configurations`;

            default:
                return `### For ${siemId}
- The converted queries will be specific to your ${siemId} environment
- Refer to your SIEM's documentation for best practices when importing these queries
- Consider testing in a development environment before deploying to production`;
        }
    };

    // Add the dynamically generated README to the zip
    zip.file("README.md", generateReadme());

    // Generate the zip file
    zip.generateAsync({type: 'blob'})
        .then(content => {
            // Create a download link and trigger the download
            const link = document.createElement('a');
            link.href = URL.createObjectURL(content);
            link.download = 'detection_studio_export.zip';
            link.click();

            // Clean up
            URL.revokeObjectURL(link.href);
        });
}
