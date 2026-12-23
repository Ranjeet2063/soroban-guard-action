import { SecurityAuditResult, Severity } from '../analyzer/security.js';

function mapSeverityToSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  switch (severity) {
    case 'CRITICAL':
    case 'HIGH':
      return 'error';
    case 'MEDIUM':
      return 'warning';
    case 'LOW':
    case 'INFO':
    default:
      return 'note';
  }
}

export function generateSarifReport(
  securityResult: SecurityAuditResult,
  toolVersion = '1.3.0'
): string {
  const seenRules = new Map<string, { id: string; name: string; shortDescription: { text: string }; help: { text: string } }>();

  for (const finding of securityResult.findings) {
    if (!seenRules.has(finding.ruleId)) {
      seenRules.set(finding.ruleId, {
        id: finding.ruleId,
        name: finding.ruleId,
        shortDescription: { text: finding.title },
        help: { text: `${finding.description}\n\nRemediation: ${finding.remediation}` },
      });
    }
  }

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Soroban Guard',
            version: toolVersion,
            informationUri: 'https://github.com/Ranjeet2063/soroban-guard-action',
            rules: Array.from(seenRules.values()),
          },
        },
        results: securityResult.findings.map((finding) => ({
          ruleId: finding.ruleId,
          level: mapSeverityToSarifLevel(finding.severity),
          message: {
            text: `${finding.title}: ${finding.description} Remediation: ${finding.remediation}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: finding.file.replace(/\\/g, '/'),
                },
                region: {
                  startLine: Math.max(1, finding.line),
                },
              },
            },
          ],
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
