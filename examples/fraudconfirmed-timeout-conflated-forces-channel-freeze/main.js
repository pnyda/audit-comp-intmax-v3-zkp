'use strict';
// PoC: L1 `IntmaxRollup.fraudProof` emits the same unscoped `FraudConfirmed(id, prover)` event for
// both (a) proven fraud and (b) proof-free timeout removal. This script feeds that exact decoded
// event shape through the unmodified `node/` routing and classifier modules and verifies that
// every channel configured on the emitting rollup is pushed into co-signer defensive mode
// (`ATTACK_SUSPECTED`) and delegate sticky exit mode (`EQUIVOCATION`).
//
// Run from anywhere: node examples/fraudconfirmed-timeout-conflated-forces-channel-freeze/main.js

const path = require('path');
const REPO = path.resolve(__dirname, '../..');
const watcher = require(path.join(REPO, 'node/common/chain-watcher.js'));
const cos = require(path.join(REPO, 'node/cosigner/classify.js'));
const del = require(path.join(REPO, 'node/delegate/classify.js'));

const ROLLUP = '0x' + 'cd7a'.padEnd(40, '0');
const channels = [
  { id: 1, rollup: ROLLUP, manager: '0x' + 'a1'.padEnd(40, '0') },
  { id: 2, rollup: ROLLUP, manager: '0x' + 'a2'.padEnd(40, '0') },
  { id: 3, rollup: ROLLUP, manager: '0x' + 'a3'.padEnd(40, '0') },
  { id: 9, rollup: '0x' + 'ee'.padEnd(40, '0'), manager: '0x' + 'a9'.padEnd(40, '0') }, // different rollup
];

// Exact decoded args of `event FraudConfirmed(uint256 indexed id, address indexed prover)`.
const fraudArgs = { id: '1', prover: '0x' + 'beef'.padEnd(40, '0') };

const routed = watcher.routeEventChannelIds(channels, {
  contract: 'rollup',
  address: ROLLUP,
  kind: 'FraudConfirmed',
  args: fraudArgs,
});
console.log('FraudConfirmed routed channelIds =', JSON.stringify(routed));

// Contrast: a channel-bearing event is scoped to exactly one channel.
const scoped = watcher.routeEventChannelIds(channels, {
  contract: 'rollup',
  address: ROLLUP,
  kind: 'BlockPosted',
  args: { channelId: 2 },
});
console.log('BlockPosted(channelId=2) routed channelIds =', JSON.stringify(scoped));

const chainEvent = {
  source: 'chain',
  kind: 'FraudConfirmed',
  contract: 'rollup',
  address: ROLLUP,
  args: fraudArgs,
  channelId: null,
  channelIds: routed,
  blockNumber: 4001,
  txHash: '0x' + '11'.repeat(32),
  logIndex: 0,
};

const cosBranch = cos.classify(chainEvent, { status: 'active', mode: undefined });
const cosDefBranch = cos.classify(chainEvent, { status: 'active', mode: 'defensive' });
const delBranch = del.classify(chainEvent, { mode: 'normal' });
const delExitBranch = del.classify(chainEvent, { mode: 'exiting' });

console.log('cosigner classify(normal) =', cosBranch);
console.log('cosigner classify(defensive) =', cosDefBranch);
console.log('delegate classify(SYNCED) =', delBranch);
console.log('delegate classify(EXITING) =', delExitBranch);

const allChannelsHit = routed.length === 3 && routed.includes(1) && routed.includes(2) && routed.includes(3);
const scopedOnlyOne = scoped.length === 1 && scoped[0] === 2;
console.log({
  allRollupChannelsHitByTimeoutEvent: allChannelsHit,
  unrelatedRollupExcluded: !routed.includes(9),
  cosignerBranch: cosBranch,
  cosignerConsequence: cosBranch === 'ATTACK_SUSPECTED' ? 'enterDefensiveMode: co-signing paused until operator all-clear' : 'none',
  delegateBranch: delBranch,
  delegateConsequence: delBranch === 'EQUIVOCATION' ? 'enterExitMode: sticky exit, attemptCloseRequest (requestCloseAsParticipant)' : 'none',
});

if (!allChannelsHit || !scopedOnlyOne || routed.includes(9) || cosBranch !== 'ATTACK_SUSPECTED' || delBranch !== 'EQUIVOCATION') {
  console.error('PoC FAILED');
  process.exit(1);
}
console.log('PoC OK: one timeout event reaches every cosigner/delegate channel on the rollup');
