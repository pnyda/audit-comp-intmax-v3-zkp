'use strict';
// End-to-end zero-mock PoC for `zero-recipient-deposit-wedges-global-deposit-sequence`.
//
// Runs entirely against unmodified production components on a local Anvil chain:
//   1. Spawns a fresh `anvil` (chain id 31337) on an ephemeral port.
//   2. Deploys the unmodified `IntmaxRollup` + real `PinnedMleVerifierV2` (validity & withdrawal)
//      + real `BlobKZGVerifierExt` via `contracts/script/Deploy.s.sol`.
//   3. Runs the unmodified `channel_member setup-backing` (empty genesis) to create a real
//      backed channel directory (`channel_backing.json`, `balance_vd.bin`, `channel_attestation.bin`).
//   4. Sends two real L1 transactions on Anvil:
//        - tx0 (attacker, 0 ETH): `IntmaxRollup.deposit(bytes32(0), 0, 0, bytes32(0))`
//        - tx1 (Alice, 1 ETH):    `IntmaxRollup.deposit(ch7.deposit_recipient, 0, 1 ether, bytes32(0))`
//      then mines 12 blocks (`anvil_mine`) so both deposits satisfy the sequencer's real
//      reorg-safety confirmation depth (`minConfirmations() === 12`).
//   5. Drives the unmodified `api/lib/deposit-sequencer.js`, `api/lib/cli.js`,
//      `api/lib/block-producer.js`, `channel_member inspect-l1-deposit --journal-only`,
//      and `block_producer_service` with ZERO stubs or `require.cache` overrides, confirming:
//        - `block_producer_service` rejects tx0 with `deposit recipient must be non-zero`;
//        - two consecutive `sequencer.run()` calls persist `pending = ['0', '1']` and leave
//          `nextDepositIndex === 0`;
//        - `sequencer.importThrough(7, tx1, ...)` fails with the same error; and
//        - direct `producer.postDeposit(...)` for the CLI-inspected tx1 fails with
//          `stale or skipped; producer expects 0`.
//
// Usage:
//   node examples/zero-recipient-deposit-wedges-global-deposit-sequence/main.js
//
// Requires:
//   - `anvil`, `cast`, `forge` (on PATH or under ~/.foundry/bin)
//   - `target/release/block_producer_service` (or BLOCK_PRODUCER_BIN)
//   - `target/release/channel_member` (or CHANNEL_MEMBER_BIN)

const { execFileSync, spawn } = require('child_process');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');

const REPO = path.resolve(__dirname, '..', '..');
const CONTRACTS = path.join(REPO, 'contracts');
const PRODUCER_BIN = process.env.BLOCK_PRODUCER_BIN ||
  path.join(REPO, 'target', 'release', 'block_producer_service');
const CLI_BIN = process.env.CHANNEL_MEMBER_BIN ||
  path.join(REPO, 'target', 'release', 'channel_member');

const ZERO_BYTES32 = '0x' + '00'.repeat(32);
const ONE_ETH_WEI = '1000000000000000000';

// Standard public Foundry/Anvil deterministic dev keys (chain id 31337 only).
const DEPLOYER_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80'; // account #0
const ATTACKER_KEY = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d'; // account #1
const ALICE_KEY = '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a';    // account #2

function findBinary(name) {
  const candidates = [
    path.join(os.homedir(), '.foundry', 'bin', name),
    path.join(os.homedir(), '.foundryup', 'bin', name),
  ];
  try {
    const resolved = execFileSync('which', [name], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    if (resolved) return resolved;
  } catch (_) {}
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

const ANVIL_BIN = findBinary('anvil');
const CAST_BIN = findBinary('cast');
const FORGE_BIN = findBinary('forge');

for (const [label, bin, hint] of [
  ['anvil', ANVIL_BIN, 'Install Foundry or add ~/.foundry/bin to PATH.'],
  ['cast', CAST_BIN, 'Install Foundry or add ~/.foundry/bin to PATH.'],
  ['forge', FORGE_BIN, 'Install Foundry or add ~/.foundry/bin to PATH.'],
  ['block_producer_service', fs.existsSync(PRODUCER_BIN) ? PRODUCER_BIN : null,
    'Build with `cargo build --release --features authenticated-tail-receive --bin block_producer_service` or set BLOCK_PRODUCER_BIN.'],
  ['channel_member', fs.existsSync(CLI_BIN) ? CLI_BIN : null,
    'Build with `cargo build --release --features authenticated-tail-receive --bin channel_member` or set CHANNEL_MEMBER_BIN.'],
]) {
  if (!bin) {
    console.error(`Missing ${label}. ${hint}`);
    process.exit(1);
  }
}

// Ensure child processes (`channel_member`, `api/lib/cli.js`) can invoke bare `cast` / `forge`.
const foundryBinDir = path.dirname(CAST_BIN);
if (!String(process.env.PATH || '').split(path.delimiter).includes(foundryBinDir)) {
  process.env.PATH = `${foundryBinDir}${path.delimiter}${process.env.PATH || ''}`;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

async function waitForRpc(rpcUrl, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const raw = execFileSync(CAST_BIN, ['chain-id', '--rpc-url', rpcUrl], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      }).trim();
      if (raw === '31337') return;
    } catch (_) {}
    await new Promise(r => setTimeout(r, 100));
  }
  throw new Error(`anvil RPC did not become ready at ${rpcUrl} within ${timeoutMs}ms`);
}

function cast(args) {
  return execFileSync(CAST_BIN, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function deployRollup(rpcUrl) {
  console.log('=== Step 1: Deploy unmodified IntmaxRollup via script/Deploy.s.sol ===');
  const out = execFileSync(
    FORGE_BIN,
    [
      'script',
      'script/Deploy.s.sol:Deploy',
      '--rpc-url', rpcUrl,
      '--private-key', DEPLOYER_KEY,
      '--broadcast',
      '--slow',
      '--offline',
    ],
    {
      cwd: CONTRACTS,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, ETH_FROM: '' },
    }
  );
  const match = out.match(/IntmaxRollup\s*:\s*(0x[0-9a-fA-F]{40})/);
  if (!match) {
    throw new Error(`Could not parse IntmaxRollup address from Deploy.s.sol output:\n${out}`);
  }
  const rollup = match[1];
  console.log('deployed IntmaxRollup:', rollup);
  return rollup;
}

function setupChannelBacking(work, rpcUrl, rollup, ch) {
  console.log(`\n=== Step 2: Run real channel_member setup-backing for channel ${ch} (empty genesis) ===`);
  const chDir = path.join(work, `ch${ch}`);
  fs.mkdirSync(chDir, { recursive: true, mode: 0o700 });
  execFileSync(CLI_BIN, ['setup-backing', rpcUrl, rollup], {
    cwd: chDir,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'inherit'],
    env: {
      ...process.env,
      INTMAX_CHANNEL: String(ch),
      INTMAX_INSECURE_DETERMINISTIC_KEYS: '1',
      SETUP_BACKING_EMPTY_GENESIS: '1',
    },
  });
  const backing = JSON.parse(fs.readFileSync(path.join(chDir, 'channel_backing.json'), 'utf8'));
  if (!backing.rollup || !backing.deposit_recipient) {
    throw new Error(`channel_backing.json missing rollup or deposit_recipient: ${JSON.stringify(backing)}`);
  }
  console.log(`channel ${ch} deposit_recipient:`, backing.deposit_recipient);
  return backing;
}

async function main() {
  const port = await getFreePort();
  const rpcUrl = `http://127.0.0.1:${port}`;
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'intmax-zero-recipient-poc-'));
  let anvil = null;
  let anvilLogFd = null;
  let producer = null;

  try {
    // Write Anvil logs to a file inside `work` so synchronous child calls never stall a pipe.
    const anvilLogPath = path.join(work, 'anvil.log');
    anvilLogFd = fs.openSync(anvilLogPath, 'w');
    anvil = spawn(ANVIL_BIN, ['--host', '127.0.0.1', '--port', String(port), '--chain-id', '31337', '--silent'], {
      stdio: ['ignore', anvilLogFd, anvilLogFd],
    });
    anvil.on('exit', (code, signal) => {
      if (code !== null && code !== 0 && signal !== 'SIGTERM') {
        try {
          console.error(`anvil exited unexpectedly (code=${code}, signal=${signal}):\n${fs.readFileSync(anvilLogPath, 'utf8')}`);
        } catch (_) {}
      }
    });
    await waitForRpc(rpcUrl);
    console.log(`anvil ready at ${rpcUrl} (chainId 31337)`);

    const rollup = deployRollup(rpcUrl);
    const deployBlock = Number(cast(['block-number', '--rpc-url', rpcUrl]));

    const ch = 7;
    const backing = setupChannelBacking(work, rpcUrl, rollup, ch);

    console.log('\n=== Step 3: Send real L1 deposit transactions on Anvil ===');
    const tx0Receipt = JSON.parse(cast([
      'send', rollup,
      'deposit(bytes32,uint32,uint256,bytes32)',
      ZERO_BYTES32, '0', '0', ZERO_BYTES32,
      '--value', '0',
      '--private-key', ATTACKER_KEY,
      '--rpc-url', rpcUrl,
      '--json',
    ]));
    const tx0 = tx0Receipt.transactionHash;
    console.log('tx0 (attacker zero-recipient, 0 ETH):', tx0, `block=${parseInt(tx0Receipt.blockNumber, 16)}`);

    const tx1Receipt = JSON.parse(cast([
      'send', rollup,
      'deposit(bytes32,uint32,uint256,bytes32)',
      backing.deposit_recipient, '0', ONE_ETH_WEI, ZERO_BYTES32,
      '--value', ONE_ETH_WEI,
      '--private-key', ALICE_KEY,
      '--rpc-url', rpcUrl,
      '--json',
    ]));
    const tx1 = tx1Receipt.transactionHash;
    console.log('tx1 (Alice legitimate deposit, 1 ETH):', tx1, `block=${parseInt(tx1Receipt.blockNumber, 16)}`);

    const depositCount = cast(['call', rollup, 'depositCount()(uint64)', '--rpc-url', rpcUrl]);
    const totalEscrowed = cast(['call', rollup, 'totalEscrowed()(uint256)', '--rpc-url', rpcUrl]);
    console.log(`on-chain depositCount=${depositCount}, totalEscrowed=${totalEscrowed}`);
    if (depositCount !== '2' || !totalEscrowed.startsWith(ONE_ETH_WEI)) {
      throw new Error(`unexpected rollup state: depositCount=${depositCount}, totalEscrowed=${totalEscrowed}`);
    }

    // Mine 12 blocks so both real deposits satisfy deposit-sequencer.js's minConfirmations() === 12.
    cast(['rpc', 'anvil_mine', '0xc', '--rpc-url', rpcUrl]);

    // Configure unmodified API modules against live Anvil and real Rust binaries (ZERO stubs).
    process.env.RPC = rpcUrl;
    process.env.INTMAX_WORK_DIR = work;
    process.env.INTMAX_CHANNELS = String(ch);
    process.env.DEPOSIT_SCAN_FROM_BLOCK = String(deployBlock);
    process.env.L1_LOG_WINDOW_BLOCKS = '1000';
    process.env.BLOCK_PRODUCER_BIN = PRODUCER_BIN;
    process.env.CHANNEL_MEMBER_BIN = CLI_BIN;
    process.env.INTMAX_INSECURE_DETERMINISTIC_KEYS = '1';

    const cli = require(path.join(REPO, 'api', 'lib', 'cli'));
    producer = require(path.join(REPO, 'api', 'lib', 'block-producer'));
    const sequencer = require(path.join(REPO, 'api', 'lib', 'deposit-sequencer'));
    const withLock = (_ch, fn) => fn();

    console.log('\n=== Step 4: Real channel_member inspect-l1-deposit + real block_producer_service ===');
    const req0Path = cli.wc(ch, 'poc_deposit0.json');
    cli.cli(ch, ['inspect-l1-deposit', tx0, rpcUrl, 'poc_deposit0.json', '--journal-only', '0']);
    const req0 = JSON.parse(fs.readFileSync(req0Path, 'utf8'));
    console.log('CLI-inspected tx0:', JSON.stringify(req0));

    let part1Rejected = false;
    try {
      await producer.postDeposit(req0);
      console.log('UNEXPECTED: zero-recipient deposit accepted by producer');
    } catch (e) {
      part1Rejected = String(e.message).includes('deposit recipient must be non-zero');
      console.log('real producer rejection:', e.message);
    }
    const statusAfterPart1 = await producer.status();
    console.log('after direct tx0 rejection nextDepositIndex =', statusAfterPart1.nextDepositIndex);

    console.log('\n=== Step 5: Unmodified api/lib/deposit-sequencer.js against live Anvil ===');
    let run1Rejected = false;
    try {
      await sequencer.run(withLock);
      console.log('UNEXPECTED: sequencer run #1 succeeded');
    } catch (e) {
      run1Rejected = String(e.message).includes('deposit recipient must be non-zero');
      console.log('run #1 rejected:', e.message);
    }
    const state1 = JSON.parse(fs.readFileSync(path.join(work, 'producer', 'deposit-sequencer.json'), 'utf8'));
    console.log('pending after run #1:', Object.keys(state1.pending));
    console.log('producer nextDepositIndex:', (await producer.status()).nextDepositIndex);

    let run2Rejected = false;
    try {
      await sequencer.run(withLock);
      console.log('UNEXPECTED: sequencer run #2 succeeded');
    } catch (e) {
      run2Rejected = String(e.message).includes('deposit recipient must be non-zero');
      console.log('run #2 rejected:', e.message);
    }
    const state2 = JSON.parse(fs.readFileSync(path.join(work, 'producer', 'deposit-sequencer.json'), 'utf8'));
    console.log('pending after run #2:', Object.keys(state2.pending));
    console.log('producer nextDepositIndex:', (await producer.status()).nextDepositIndex);

    let importRejected = false;
    try {
      await sequencer.importThrough(ch, tx1, withLock);
      console.log('UNEXPECTED: importThrough succeeded');
    } catch (e) {
      importRejected = String(e.message).includes('deposit recipient must be non-zero');
      console.log('importThrough for legitimate deposit #1 rejected:', e.message);
    }

    const req1Path = cli.wc(ch, 'poc_deposit1.json');
    cli.cli(ch, ['inspect-l1-deposit', tx1, rpcUrl, 'poc_deposit1.json', '--journal-only', '1']);
    const req1 = JSON.parse(fs.readFileSync(req1Path, 'utf8'));
    let skippedRejected = false;
    try {
      await producer.postDeposit(req1);
      console.log('UNEXPECTED: skipped deposit #1 accepted');
    } catch (e) {
      skippedRejected = String(e.message).includes('stale or skipped; producer expects 0');
      console.log('direct postDeposit for legitimate deposit #1 rejected:', e.message);
    }

    const pass =
      part1Rejected &&
      statusAfterPart1.nextDepositIndex === 0 &&
      run1Rejected &&
      run2Rejected &&
      Object.keys(state2.pending).join(',') === '0,1' &&
      (await producer.status()).nextDepositIndex === 0 &&
      importRejected &&
      skippedRejected;

    console.log(
      '\nRESULT:',
      pass
        ? 'PASS: zero-recipient deposit on live Anvil permanently wedges the real producer and deposit sequencer'
        : 'FAIL'
    );
    process.exitCode = pass ? 0 : 1;
  } finally {
    try { if (producer) producer.stop(); } catch (_) {}
    try { if (anvil && anvil.exitCode === null) anvil.kill('SIGTERM'); } catch (_) {}
    try { if (anvilLogFd !== null) fs.closeSync(anvilLogFd); } catch (_) {}
    fs.rmSync(work, { recursive: true, force: true });
  }
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
