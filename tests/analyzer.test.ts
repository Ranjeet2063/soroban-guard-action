import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { analyzeWasmFiles, inspectWasmBinary } from '../src/analyzer/wasm.js';
import { scanRustCodeForSorobanRisks } from '../src/analyzer/security.js';
import { generateMarkdownReport } from '../src/reporter/markdown.js';
import { generateSarifReport } from '../src/reporter/sarif.js';

const TEST_DIR = path.join(__dirname, 'mock_contract');

describe('Soroban Guard Test Suite', () => {
  beforeEach(() => {
    if (!fs.existsSync(TEST_DIR)) {
      fs.mkdirSync(TEST_DIR, { recursive: true });
    }
  });

  afterEach(() => {
    if (fs.existsSync(TEST_DIR)) {
      fs.rmSync(TEST_DIR, { recursive: true, force: true });
    }
  });

  it('detects missing authorization and unchecked arithmetic in vulnerable contract', () => {
    const vulnerableRustCode = `
      use soroban_sdk::{contract, contractimpl, Address, Env};

      #[contract]
      pub struct VulnerableContract;

      #[contractimpl]
      impl VulnerableContract {
          pub fn transfer_insecure(env: Env, from: Address, to: Address, amount: i128) {
              // Missing from.require_auth()!
              let mut balance = 1000i128;
              balance -= amount; // Unchecked arithmetic
              env.storage().instance().set(&from, &balance);
          }
      }
    `;

    fs.writeFileSync(path.join(TEST_DIR, 'lib.rs'), vulnerableRustCode);

    const result = scanRustCodeForSorobanRisks(TEST_DIR);

    expect(result.criticalCount).toBeGreaterThan(0);
    expect(result.findings.some((f) => f.ruleId === 'SOROBAN-AUTH-01')).toBe(true);
    expect(result.findings.some((f) => f.ruleId === 'SOROBAN-MATH-01')).toBe(true);
    expect(result.findings.some((f) => f.ruleId === 'SOROBAN-TTL-01')).toBe(true);
  });

  it('passes cleanly on secure Soroban contract with require_auth and safe math', () => {
    const secureRustCode = `
      use soroban_sdk::{contract, contractimpl, Address, Env};

      #[contract]
      pub struct SecureContract;

      #[contractimpl]
      impl SecureContract {
          pub fn transfer_secure(env: Env, from: Address, to: Address, amount: i128) {
              from.require_auth();
              env.storage().instance().extend_ttl(100, 1000);
              let balance: i128 = 1000;
              let new_balance = balance.checked_sub(amount).expect("math overflow");
              env.storage().instance().set(&from, &new_balance);
          }
      }
    `;

    fs.writeFileSync(path.join(TEST_DIR, 'lib.rs'), secureRustCode);

    const result = scanRustCodeForSorobanRisks(TEST_DIR);
    expect(result.criticalCount).toBe(0);
    expect(result.findings.some((f) => f.ruleId === 'SOROBAN-AUTH-01')).toBe(false);
  });

  it('detects critical temporary storage misuse and unauthorized token transfer', () => {
    const vulnerableTokenCode = `
      use soroban_sdk::{contract, contractimpl, Address, Env, token};

      #[contract]
      pub struct TokenVault;

      #[contractimpl]
      impl TokenVault {
          pub fn store_balance_insecure(env: Env, user: Address, balance: i128) {
              env.storage().instance().extend_ttl(100, 1000);
              // Insecure: storing critical user balance in temporary storage!
              env.storage().temporary().set(&user, &balance);
          }

          pub fn payout_unauthorized(env: Env, token_address: Address, from: Address, to: Address, amount: i128) {
              env.storage().instance().extend_ttl(100, 1000);
              // Insecure: missing from.require_auth() before token transfer!
              let client = token::Client::new(&env, &token_address);
              client.transfer(&from, &to, &amount);
          }
      }
    `;

    fs.writeFileSync(path.join(TEST_DIR, 'lib.rs'), vulnerableTokenCode);

    const result = scanRustCodeForSorobanRisks(TEST_DIR);

    expect(result.findings.some((f) => f.ruleId === 'SOROBAN-STORAGE-02')).toBe(true);
    expect(result.findings.some((f) => f.ruleId === 'SOROBAN-SAC-01')).toBe(true);
    expect(result.criticalCount).toBeGreaterThan(0);
  });

  it('correctly audits WASM file sizes and detects threshold breach', () => {
    const mockWasm = Buffer.alloc(100 * 1024); // 100 KB
    fs.writeFileSync(path.join(TEST_DIR, 'test_contract.wasm'), mockWasm);

    // Limit set to 64 KB, file is 100 KB -> should exceed
    const auditResult = analyzeWasmFiles(TEST_DIR, 64);
    expect(auditResult.artifacts.length).toBe(1);
    expect(auditResult.hasExceeded).toBe(true);
    expect(auditResult.artifacts[0].sizeKb).toBe(100);

    // Generate markdown report
    const emptySecurity = { findings: [], criticalCount: 0, highCount: 0, mediumCount: 0, lowCount: 0 };
    const md = generateMarkdownReport(auditResult, emptySecurity, 64);
    expect(md).toContain('CI AUDIT FAILED');
    expect(md).toContain('100 KB');
  });

  it('detects unauthenticated upgrade, reentrancy CEI violation, and panic macros', () => {
    const code = `
      pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
          env.deployer().update_current_contract_wasm(new_wasm_hash);
          env.storage().instance().set(&DataKey::Version, &2u32);
      }
      pub fn bad_withdraw(env: Env, target: Address) {
          env.invoke_contract::<Val>(&target, &symbol_short!("cb"), vec![&env]);
          env.storage().persistent().set(&DataKey::Paid, &true);
          panic!("unreachable");
      }
    `;
    fs.writeFileSync(path.join(TEST_DIR, 'upgrade_reentrancy.rs'), code);

    const result = scanRustCodeForSorobanRisks(TEST_DIR);
    expect(result.findings.some((f) => f.ruleId === 'SOROBAN-UPGRADE-01')).toBe(true);
    expect(result.findings.some((f) => f.ruleId === 'SOROBAN-REENTRANCY-01')).toBe(true);
    expect(result.findings.some((f) => f.ruleId === 'SOROBAN-PANIC-02')).toBe(true);
  });

  it('respects // soroban-guard-ignore inline suppression', () => {
    const code = `
      pub fn safe_helper(env: Env) {
          env.storage().instance().extend_ttl(100, 1000);
          // soroban-guard-ignore
          let val = env.storage().instance().get::<_, u32>(&DataKey::Count).unwrap();
      }
    `;
    fs.writeFileSync(path.join(TEST_DIR, 'suppressed.rs'), code);

    const result = scanRustCodeForSorobanRisks(TEST_DIR);
    expect(result.findings.some((f) => f.ruleId === 'SOROBAN-PANIC-01')).toBe(false);
  });

  it('parses real WASM binary sections for debug symbols and Soroban spec metadata', () => {
    const encodeCustomSection = (name: string): Buffer => {
      const nameBuf = Buffer.from(name, 'utf8');
      const payload = Buffer.concat([Buffer.from([nameBuf.length]), nameBuf]);
      return Buffer.concat([Buffer.from([0x00, payload.length]), payload]);
    };

    const header = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    const releaseWasm = Buffer.concat([header, encodeCustomSection('contractspecv0')]);
    const debugWasm = Buffer.concat([
      header,
      encodeCustomSection('contractspecv0'),
      encodeCustomSection('.debug_info'),
    ]);

    const releaseSummary = inspectWasmBinary(releaseWasm);
    expect(releaseSummary.isValidWasm).toBe(true);
    expect(releaseSummary.hasSorobanSpec).toBe(true);
    expect(releaseSummary.hasDebugSymbols).toBe(false);

    const debugSummary = inspectWasmBinary(debugWasm);
    expect(debugSummary.isValidWasm).toBe(true);
    expect(debugSummary.hasSorobanSpec).toBe(true);
    expect(debugSummary.hasDebugSymbols).toBe(true);
  });

  it('generates valid SARIF v2.1.0 report with mapped severities', () => {
    const code = `
      pub fn set_admin(env: Env, new_admin: Address) {
          env.storage().instance().set(&DataKey::Admin, &new_admin);
          env.storage().instance().extend_ttl(100, 1000);
      }
    `;
    fs.writeFileSync(path.join(TEST_DIR, 'sarif_target.rs'), code);

    const result = scanRustCodeForSorobanRisks(TEST_DIR);
    const sarif = JSON.parse(generateSarifReport(result, '1.3.0'));
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].tool.driver.name).toBe('Soroban Guard');
    expect(sarif.runs[0].tool.driver.version).toBe('1.3.0');
    expect(sarif.runs[0].results.some((r: any) => r.ruleId === 'SOROBAN-UPGRADE-01' && r.level === 'error')).toBe(true);
  });
});
