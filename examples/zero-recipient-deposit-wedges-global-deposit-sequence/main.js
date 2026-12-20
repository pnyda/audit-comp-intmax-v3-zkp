'use strict';
// PoC for `zero-recipient-deposit-wedges-global-deposit-sequence`.
//
// Exercises the unmodified:
//  (1) Rust `block_producer_service` binary (via `api/lib/block-producer.js`) rejecting a
//      zero-recipient deposit at the producer's next deposit index; and
//  (2) `api/lib/deposit-sequencer.js` against that real producer service, showing that a
//      later legitimate deposit to a channel can never be consumed or credited because the
//      sequencer retries index 0 forever and the producer refuses to advance past it.
//
// The L1 half (`IntmaxRollup.deposit` accepting `recipient == bytes32(0)` with zero value
// and emitting `Deposited`) is reproduced by
// `contracts/test/zero-recipient-deposit-wedges-global-deposit-sequence.t.sol`.
//
// Usage:
//   node examples/zero-recipient-deposit-wedges-global-deposit-sequence/main.js
//
// Requires `target/release/block_producer_service` (or `BLOCK_PRODUCER_BIN` pointing to it).

const fs = require('fs');
const os = require('os');
const path = require('path');

const REPO = path.resolve(__dirname, '..', '..');
const BIN = process.env.BLOCK_PRODUCER_BIN ||
  path.join(REPO, 'target', 'release', 'block_producer_service');

if (!fs.existsSync(BIN)) {
  console.error(`Missing block_producer_service binary at: ${BIN}`);
  console.error('Build it with `cargo build --release --bin block_producer_service` or set BLOCK_PRODUCER_BIN.');
  process.exit(1);
}

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'intmax-zero-recipient-poc-'));
process.env.INTMAX_WORK_DIR = work;
process.env.INTMAX_CHANNELS = '7,8';
process.env.DEPOSIT_SCAN_FROM_BLOCK = '100';
process.env.L1_LOG_WINDOW_BLOCKS = '1000';
process.env.BLOCK_PRODUCER_BIN = BIN;

const cli = require(path.join(REPO, 'api', 'lib', 'cli'));
const producer = require(path.join(REPO, 'api', 'lib', 'block-producer'));

const ROLLUP = '0x' + '3c'.repeat(20);
const TOPIC0 = '0x35cffad0c6ce159deaf160c503b69a374a9751e480083db7e6849e00f1a2c4fe';
const ZERO_RECIPIENT = '0x' + '00'.repeat(32);
const RECIPIENT7 = '0x' + '07'.repeat(32);
const ALICE = '0x' + 'a1'.repeat(20);
const ATTACKER = '0x' + '11'.repeat(20);

function word(hexNo0x) {
  return hexNo0x.replace(/^0x/, '').padStart(64, '0');
}

async function part1() {
  console.log('=== Part 1: real block_producer_service postDeposit ===');
  const status0 = await producer.status();
  console.log('initial nextDepositIndex =', status0.nextDepositIndex);

  const zeroDeposit = {
    depositIndex: 0,
    depositor: ATTACKER,
    recipient: ZERO_RECIPIENT,
    tokenIndex: 0,
    amount: '0',
    auxData: '0x' + '00'.repeat(32),
    expectedDepositHashChain: '0x' + '00'.repeat(32),
  };
  let rejected = false;
  try {
    await producer.postDeposit(zeroDeposit);
    console.log('UNEXPECTED: zero-recipient deposit accepted');
  } catch (e) {
    rejected = String(e.message).includes('deposit recipient must be non-zero');
    console.log('real producer rejection:', e.message);
  }
  const status1 = await producer.status();
  console.log('after rejection nextDepositIndex =', status1.nextDepositIndex);
  return rejected && status1.nextDepositIndex === 0;
}

async function part2() {
  console.log('\n=== Part 2: real api/lib/deposit-sequencer.js ===');

  const chain = {
    head: 5000,
    deposits: [
      { index: 0, recipient: ZERO_RECIPIENT, depositor: ATTACKER, amount: '0', block: 200, txHash: '0x' + '00'.repeat(31) + '01' },
      { index: 1, recipient: RECIPIENT7, depositor: ALICE, amount: 'de0b6b3a7640000', block: 201, txHash: '0x' + '00'.repeat(31) + '02' },
    ],
  };

  cli.sh = (_bin, args) => {
    const method = args[1];
    if (method === 'eth_blockNumber') return JSON.stringify('0x' + chain.head.toString(16));
    if (method === 'eth_getLogs') {
      const filter = JSON.parse(args[2]);
      const from = parseInt(filter.fromBlock, 16);
      const to = parseInt(filter.toBlock, 16);
      return JSON.stringify(chain.deposits.filter(d => d.block >= from && d.block <= to).map(d => ({
        address: ROLLUP,
        transactionHash: d.txHash,
        blockNumber: '0x' + d.block.toString(16),
        topics: [TOPIC0, '0x' + word(d.index.toString(16))],
        data: '0x'
          + word(d.depositor)
          + word(d.recipient)
          + word('0')
          + word(d.amount)
          + word('0')
          + word('0'),
      })));
    }
    if (method === 'eth_getTransactionReceipt') {
      const txHash = args[2];
      const d = chain.deposits.find(x => x.txHash === txHash);
      return JSON.stringify(d ? {
        status: '0x1',
        blockNumber: '0x' + d.block.toString(16),
        logs: [{
          address: ROLLUP,
          topics: [TOPIC0, '0x' + word(d.index.toString(16))],
          data: '0x'
            + word(d.depositor)
            + word(d.recipient)
            + word('0')
            + word(d.amount)
            + word('0')
            + word('0'),
        }],
      } : null);
    }
    throw new Error('unexpected rpc ' + method);
  };
  cli.chainId = () => 11155111;

  // Mirror of `channel_member inspect-l1-deposit --journal-only` (src/bin/channel_member.rs:18881-18995):
  // emits the exact ProductionDepositRequest shape built from the Deposited log, passing an all-zero
  // recipient word through unchanged via Bytes32::from_hex.
  cli.cli = (ch, args) => {
    if (args[0] !== 'inspect-l1-deposit') throw new Error('unexpected cli ' + args[0]);
    const index = Number(args[args.indexOf('--journal-only') + 1]);
    const d = chain.deposits.find(x => x.index === index);
    const req = {
      depositIndex: d.index,
      depositor: d.depositor,
      recipient: d.recipient,
      tokenIndex: 0,
      amount: BigInt('0x' + d.amount).toString(),
      auxData: '0x' + '00'.repeat(32),
      expectedDepositHashChain: '0x' + '00'.repeat(32),
    };
    fs.writeFileSync(cli.wc(ch, args[3]), JSON.stringify(req), { mode: 0o600 });
    return JSON.stringify(req);
  };

  fs.mkdirSync(path.join(work, 'ch7'), { recursive: true });
  fs.mkdirSync(path.join(work, 'ch8'), { recursive: true });
  for (const ch of [7, 8]) {
    fs.writeFileSync(path.join(work, 'ch' + ch, 'channel_backing.json'),
      JSON.stringify({ rollup: ROLLUP, deposit_recipient: ch === 7 ? RECIPIENT7 : '0x' + '08'.repeat(32) }));
    fs.writeFileSync(path.join(work, 'ch' + ch, 'channel_snapshot.json'),
      JSON.stringify({
        state: {
          balanceState: {
            memberCount: 3,
            delegateCount: 1,
            recipients: ['0x' + 'aa'.repeat(20), '0x' + 'aa'.repeat(20), '0x' + 'aa'.repeat(20), '0x' + '0d'.repeat(20)],
          },
        },
      }));
  }

  // Stub only the channel-credit pipeline; the zero-recipient entry never enters credit().
  const pipelinePath = require.resolve(path.join(REPO, 'api', 'lib', 'deposit-pipeline'));
  require.cache[pipelinePath] = {
    exports: {
      importL1Deposit: async () => { throw new Error('credit path should not be reached for zero recipient'); },
    },
  };

  const sequencer = require(path.join(REPO, 'api', 'lib', 'deposit-sequencer'));
  const withLock = (_ch, fn) => fn();

  try {
    await sequencer.run(withLock);
    console.log('UNEXPECTED: sequencer run #1 succeeded');
    return false;
  } catch (e) {
    console.log('run #1 rejected:', e.message);
  }
  const state1 = JSON.parse(fs.readFileSync(path.join(work, 'producer', 'deposit-sequencer.json'), 'utf8'));
  console.log('pending after run #1:', Object.keys(state1.pending));
  console.log('producer nextDepositIndex:', (await producer.status()).nextDepositIndex);

  try {
    await sequencer.run(withLock);
    console.log('UNEXPECTED: sequencer run #2 succeeded');
    return false;
  } catch (e) {
    console.log('run #2 rejected:', e.message);
  }
  const state2 = JSON.parse(fs.readFileSync(path.join(work, 'producer', 'deposit-sequencer.json'), 'utf8'));
  console.log('pending after run #2:', Object.keys(state2.pending));
  console.log('producer nextDepositIndex:', (await producer.status()).nextDepositIndex);

  let importRejected = false;
  try {
    await sequencer.importThrough(7, chain.deposits[1].txHash, withLock);
    console.log('UNEXPECTED: importThrough succeeded');
    return false;
  } catch (e) {
    importRejected = String(e.message).includes('deposit recipient must be non-zero');
    console.log('importThrough for legitimate deposit #1 rejected:', e.message);
  }

  // Also demonstrate that a direct postDeposit for the later legitimate deposit #1 fails due to
  // the producer's strict contiguous-index requirement (bypassing the sequencer cannot unstick it).
  let skippedRejected = false;
  try {
    await producer.postDeposit({
      depositIndex: 1,
      depositor: ALICE,
      recipient: RECIPIENT7,
      tokenIndex: 0,
      amount: BigInt('0xde0b6b3a7640000').toString(),
      auxData: '0x' + '00'.repeat(32),
      expectedDepositHashChain: '0x' + '00'.repeat(32),
    });
    console.log('UNEXPECTED: skipped deposit #1 accepted');
  } catch (e) {
    skippedRejected = String(e.message).includes('stale or skipped; producer expects 0');
    console.log('direct postDeposit for legitimate deposit #1 rejected:', e.message);
  }

  return (
    Object.keys(state2.pending).join(',') === '0,1' &&
    (await producer.status()).nextDepositIndex === 0 &&
    importRejected &&
    skippedRejected
  );
}

(async () => {
  let ok1 = false;
  let ok2 = false;
  try {
    ok1 = await part1();
    ok2 = await part2();
  } finally {
    try { producer.stop(); } catch (_) {}
    fs.rmSync(work, { recursive: true, force: true });
  }
  console.log(
    '\nRESULT:',
    ok1 && ok2
      ? 'PASS: zero-recipient deposit permanently wedges the real producer and deposit sequencer'
      : 'FAIL'
  );
  process.exit(ok1 && ok2 ? 0 : 1);
})();
