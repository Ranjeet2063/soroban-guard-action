import * as fs from 'fs';
import * as path from 'path';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export interface SecurityFinding {
  ruleId: string;
  severity: Severity;
  title: string;
  description: string;
  file: string;
  line: number;
  snippet: string;
  remediation: string;
}

export interface SecurityAuditResult {
  findings: SecurityFinding[];
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
}

export function findRustFiles(dir: string, fileList: string[] = []): string[] {
  if (!fs.existsSync(dir)) {
    return fileList;
  }

  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name !== '.git' && entry.name !== 'target' && entry.name !== 'node_modules') {
        findRustFiles(fullPath, fileList);
      }
    } else if (entry.isFile() && entry.name.endsWith('.rs')) {
      fileList.push(fullPath);
    }
  }
  return fileList;
}

export function scanRustCodeForSorobanRisks(baseDir: string): SecurityAuditResult {
  const rustFiles = findRustFiles(baseDir);
  const findings: SecurityFinding[] = [];

  for (const file of rustFiles) {
    const content = fs.readFileSync(file, 'utf-8');
    const lines = content.split('\n');
    const relPath = path.relative(baseDir, file);
    const isTestFile =
      relPath.startsWith('test/') ||
      relPath.startsWith('tests/') ||
      relPath.endsWith('_test.rs') ||
      relPath.endsWith('.test.rs') ||
      content.includes('#[cfg(test)]');

    let insideContractImpl = false;
    let hasStorageUsage = false;
    let hasExtendTtl = false;

    // Check file level storage vs TTL extension
    if (content.includes('env.storage()')) {
      hasStorageUsage = true;
    }
    if (content.includes('extend_ttl')) {
      hasExtendTtl = true;
    }

    if (hasStorageUsage && !hasExtendTtl && !isTestFile) {
      findings.push({
        ruleId: 'SOROBAN-TTL-01',
        severity: 'HIGH',
        title: 'Missing Storage TTL Extension (`extend_ttl`)',
        description:
          'Contract writes to or reads from ledger storage but never extends TTL. Soroban storage entries can expire and get archived if not bumped.',
        file: relPath,
        line: 1,
        snippet: 'env.storage() usage without extend_ttl',
        remediation:
          'Call `env.storage().instance().extend_ttl(threshold, extend_to)` to ensure the contract state remains active.',
      });
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const lineNum = i + 1;

      if (trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) {
        continue; // skip comments
      }

      const prevTrimmed = i > 0 ? lines[i - 1].trim() : '';
      if (
        trimmed.includes('soroban-guard-ignore') ||
        prevTrimmed.includes('soroban-guard-ignore')
      ) {
        continue; // inline suppression
      }

      if (trimmed.includes('#[contractimpl]')) {
        insideContractImpl = true;
      }

      // Check Rule: Naked .unwrap() inside contract logic
      if (
        (trimmed.includes('.unwrap()') || trimmed.includes('.expect(')) &&
        !isTestFile &&
        !trimmed.startsWith('//')
      ) {
        findings.push({
          ruleId: 'SOROBAN-PANIC-01',
          severity: 'MEDIUM',
          title: 'Direct `.unwrap()` / `.expect()` in Contract Logic',
          description:
            'Unchecked unwrap causes the VM to abort with generic panic instead of structured contract error enum.',
          file: relPath,
          line: lineNum,
          snippet: trimmed,
          remediation:
            'Use `#[contracterror]` enum and return `Result<T, Error>` with `?` or `.ok_or(Error::SomeError)?`.',
        });
      }

      // Check Rule: Mutating function without require_auth check on Address argument
      if (
        trimmed.startsWith('pub fn ') &&
        trimmed.includes('env: Env') &&
        trimmed.includes('Address') &&
        !isTestFile
      ) {
        // Look ahead 25 lines to see if require_auth is called in active code
        const activeLookaheadCode = lines
          .slice(i, Math.min(i + 25, lines.length))
          .filter((l) => !l.trim().startsWith('//') && !l.trim().startsWith('/*'))
          .join('\n');

        if (
          !activeLookaheadCode.includes('.require_auth(') &&
          !activeLookaheadCode.includes('.require_auth_for_args(') &&
          (activeLookaheadCode.includes('set(') ||
            activeLookaheadCode.includes('transfer(') ||
            activeLookaheadCode.includes('mint(') ||
            activeLookaheadCode.includes('burn('))
        ) {
          findings.push({
            ruleId: 'SOROBAN-AUTH-01',
            severity: 'CRITICAL',
            title: 'Potential Missing Authorization (`require_auth`) on State Mutation',
            description:
              'Function accepts an Address and executes state mutations (set/transfer/mint) without calling `address.require_auth()`.',
            file: relPath,
            line: lineNum,
            snippet: trimmed,
            remediation:
              'Enforce explicit caller authorization: `address.require_auth()` before mutating state.',
          });
        }
      }

      // Check Rule: Raw arithmetic without checked operations in balance calculations
      if (
        (trimmed.includes(' += ') || trimmed.includes(' -= ') || trimmed.includes(' *= ')) &&
        (trimmed.includes('amount') || trimmed.includes('balance') || trimmed.includes('supply')) &&
        !isTestFile
      ) {
        findings.push({
          ruleId: 'SOROBAN-MATH-01',
          severity: 'HIGH',
          title: 'Unchecked Arithmetic in Financial Calculation',
          description:
            'Direct compound arithmetic on balance/amount variables may panic on overflow/underflow or fail unexpectedly.',
          file: relPath,
          line: lineNum,
          snippet: trimmed,
          remediation:
            'Use `checked_add`, `checked_sub`, or `checked_mul` to safely handle arithmetic boundaries.',
        });
      }

      // Check Rule: Critical state stored in Temporary storage
      if (
        trimmed.includes('env.storage().temporary().set(') &&
        (trimmed.toLowerCase().includes('balance') ||
          trimmed.toLowerCase().includes('admin') ||
          trimmed.toLowerCase().includes('owner') ||
          trimmed.toLowerCase().includes('allowance') ||
          trimmed.toLowerCase().includes('vault')) &&
        !isTestFile
      ) {
        findings.push({
          ruleId: 'SOROBAN-STORAGE-02',
          severity: 'HIGH',
          title: 'Critical Asset/Ownership State in Temporary Storage',
          description:
            'Temporary storage entries (`env.storage().temporary()`) are permanently deleted upon expiration without archival. Critical state like balances or owner keys must never use temporary storage.',
          file: relPath,
          line: lineNum,
          snippet: trimmed,
          remediation:
            'Use `env.storage().persistent()` or `env.storage().instance()` with explicit `extend_ttl` for state that must be preserved.',
        });
      }

      // Check Rule: Token Client transfer without authorizing from account
      if (
        (trimmed.includes('.transfer(&') || trimmed.includes('.transfer_from(&')) &&
        (trimmed.includes('token::Client') || trimmed.includes('client.transfer') || trimmed.includes('token_client.transfer')) &&
        !isTestFile
      ) {
        // Look back 25 lines to check if require_auth was called
        const lookbackCode = lines
          .slice(Math.max(0, i - 25), i)
          .filter((l) => !l.trim().startsWith('//') && !l.trim().startsWith('/*'))
          .join('\n');

        if (!lookbackCode.includes('.require_auth()') && !lookbackCode.includes('.require_auth_for_args(')) {
          findings.push({
            ruleId: 'SOROBAN-SAC-01',
            severity: 'CRITICAL',
            title: 'Unchecked Cross-Contract Token Transfer',
            description:
              'Token transfer invoked via Client without preceding caller authorization (`require_auth()`). External callers could execute unbacked asset transfers.',
            file: relPath,
            line: lineNum,
            snippet: trimmed,
            remediation:
              'Ensure `from.require_auth()` is invoked before executing any token client transfer.',
          });
        }
      }

      // Check Rule: Explicit panic! / todo! / unimplemented! macro
      if (
        (trimmed.includes('panic!(') ||
          trimmed.includes('todo!(') ||
          trimmed.includes('unimplemented!(')) &&
        !isTestFile
      ) {
        findings.push({
          ruleId: 'SOROBAN-PANIC-02',
          severity: 'MEDIUM',
          title: 'Explicit Panic Macro (`panic!` / `todo!` / `unimplemented!`)',
          description:
            'Explicit panic macros abort contract execution without structured error codes, making client diagnostics and recovery harder.',
          file: relPath,
          line: lineNum,
          snippet: trimmed,
          remediation:
            'Replace `panic!` / `todo!` with a typed `#[contracterror]` variant returned via `Result<T, Error>`.',
        });
      }

      // Check Rule: Unauthenticated upgrade / admin mutation entrypoint
      if (
        trimmed.startsWith('pub fn ') &&
        /\b(upgrade|update_wasm|set_admin|transfer_ownership)\s*\(/.test(trimmed) &&
        !isTestFile
      ) {
        const fnWindow = lines
          .slice(i, Math.min(i + 25, lines.length))
          .filter((l) => !l.trim().startsWith('//') && !l.trim().startsWith('/*'))
          .join('\n');

        if (!fnWindow.includes('.require_auth(') && !fnWindow.includes('.require_auth_for_args(')) {
          findings.push({
            ruleId: 'SOROBAN-UPGRADE-01',
            severity: 'CRITICAL',
            title: 'Unauthenticated Contract Upgrade / Admin Mutation',
            description:
              'Privileged lifecycle entrypoint (`upgrade` / `set_admin` / `transfer_ownership`) lacks `require_auth()` enforcement, allowing any caller to hijack or brick the contract.',
            file: relPath,
            line: lineNum,
            snippet: trimmed,
            remediation:
              'Read the stored admin address and call `admin.require_auth()` before updating WASM or admin keys.',
          });
        }
      }

      // Check Rule: Cross-contract call before storage write (reentrancy / CEI violation)
      if (
        (trimmed.includes('env.invoke_contract(') ||
          trimmed.includes('env.deployer().update_current_contract_wasm(') ||
          trimmed.includes('token_client.transfer(') ||
          trimmed.includes('client.transfer(')) &&
        !isTestFile
      ) {
        const postCallLines = lines
          .slice(i + 1, Math.min(i + 15, lines.length))
          .filter((l) => !l.trim().startsWith('//') && !l.trim().startsWith('/*'));

        const writesAfterCall = postCallLines.some((l) => {
          const t = l.trim();
          if (t.startsWith('pub fn ') || t.startsWith('fn ')) return false;
          return t.includes('env.storage()') && t.includes('.set(');
        });

        if (writesAfterCall) {
          findings.push({
            ruleId: 'SOROBAN-REENTRANCY-01',
            severity: 'HIGH',
            title: 'State Mutation After Cross-Contract Call (CEI Violation)',
            description:
              'Contract writes to ledger storage after performing an external `invoke_contract` or token transfer, violating Checks-Effects-Interactions and risking reentrancy/state-desync.',
            file: relPath,
            line: lineNum,
            snippet: trimmed,
            remediation:
              'Commit all `env.storage().*().set(...)` state updates before invoking external contracts.',
          });
        }
      }
    }
  }

  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = findings.filter((f) => f.severity === 'HIGH').length;
  const mediumCount = findings.filter((f) => f.severity === 'MEDIUM').length;
  const lowCount = findings.filter((f) => f.severity === 'LOW' || f.severity === 'INFO').length;

  return {
    findings,
    criticalCount,
    highCount,
    mediumCount,
    lowCount,
  };
}
