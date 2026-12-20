// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IntmaxRollup} from "../src/IntmaxRollup.sol";
import {BlobKZGVerifierExt} from "../src/BlobKZGVerifier.sol";
import {IPinnedMleVerifierV2} from "../src/IPinnedMleVerifierV2.sol";
import {TestProofDaVerifier} from "./helpers/ProofDaTestHelper.sol";
import {MockPinnedMleVerifierV2} from "./helpers/MockPinnedMleVerifierV2.sol";

/// @dev Mock verifier that burns a configurable amount of gas before returning
///      `MLE_INVALID = 0`, modeling a late-rejecting invalid compact proof where
///      `fraudVerdictCompact` consumes most of the honest verification budget before rejecting.
contract ExtInM02GasBurningInvalidVerifier is IPinnedMleVerifierV2 {
    uint256 public immutable override allowedChainId;
    uint256 public burnGas;

    constructor(uint256 allowedChainId_, uint256 burnGas_) {
        allowedChainId = allowedChainId_;
        burnGas = burnGas_;
    }

    function core() external view override returns (address) {
        return address(this);
    }

    function verifyCompactPublicInputs(bytes calldata) external pure override returns (uint256[] memory) {
        revert("not used");
    }

    function fraudVerdictCompact(bytes calldata, bytes32) external view override returns (uint8) {
        uint256 start = gasleft();
        uint256 target = burnGas;
        uint256 acc = 1;
        while (start - gasleft() < target) {
            acc = uint256(keccak256(abi.encodePacked(acc)));
        }
        if (acc == 0) return 2;
        return 0; // MLE_INVALID
    }
}

abstract contract ExtInM02RollupGasBase is Test {
    IntmaxRollup public rollup;
    ExtInM02GasBurningInvalidVerifier public validityVerifier;
    TestProofDaVerifier public kzg;

    address public producer = makeAddr("maliciousProducer");
    address public challenger = makeAddr("challenger");
    address public fraudTreasury = makeAddr("fraudTreasury");

    uint256 internal constant BASE_STAKE = 0.1 ether;
    uint256 internal constant POST_STAKE = 0.001 ether;
    uint256 internal constant FINALIZE_DEADLINE_BLOCKS = 3600;
    uint256 internal constant EIP_7825_TX_GAS_CAP = 16_777_216;

    function _initRollup(uint256 burnGas) internal {
        validityVerifier = new ExtInM02GasBurningInvalidVerifier(block.chainid, burnGas);
        MockPinnedMleVerifierV2 withdrawalVerifier = new MockPinnedMleVerifierV2(block.chainid);
        rollup = new IntmaxRollup(
            fraudTreasury,
            validityVerifier,
            withdrawalVerifier,
            bytes32(uint256(0x1111)),
            BASE_STAKE,
            POST_STAKE
        );
        kzg = new TestProofDaVerifier();
        rollup.setKzgVerifier(BlobKZGVerifierExt(address(kzg)));
        rollup.setBlockProducer(producer, true);

        vm.deal(producer, 10 ether);
        vm.deal(challenger, 10 ether);

        // Seed 1 deposit + 1 registration + 1 batch so depositHashChain & channelRegHashChain != 0
        vm.prank(challenger);
        rollup.deposit{value: 1 wei}(bytes32(uint256(1)), 0, 1 wei, bytes32(0));
        bytes32[] memory memberPkGs = new bytes32[](2);
        memberPkGs[0] = bytes32(uint256(0x101));
        memberPkGs[1] = bytes32(uint256(0x102));
        bytes32[] memory pkBs = new bytes32[](2);
        pkBs[0] = bytes32(uint256(0x201));
        pkBs[1] = bytes32(uint256(0x202));
        bytes32[] memory regevPks = new bytes32[](2);
        regevPks[0] = bytes32(uint256(0x301));
        regevPks[1] = bytes32(uint256(0x302));
        address[] memory recipients = new address[](2);
        recipients[0] = address(0x1111);
        recipients[1] = address(0x2222);
        rollup.registerChannel(1, 0, 0, memberPkGs, pkBs, regevPks, recipients);
        _postBatch(1, hex"01", bytes32(uint256(0x1234)));
    }

    function _makeSubBlocks(uint256 count) internal pure returns (IntmaxRollup.SubBlock[] memory sbs) {
        sbs = new IntmaxRollup.SubBlock[](count);
        uint32[] memory emptyKeys = new uint32[](0);
        for (uint256 i = 0; i < count; i++) {
            sbs[i] = IntmaxRollup.SubBlock({
                channelId: 0,
                timestamp: 1_700_000_000,
                keyIds: emptyKeys,
                txTreeRoot: bytes32(uint256(i + 1))
            });
        }
    }

    function _postBatch(uint256 subBlockCount, bytes memory proofBytes, bytes32 stateRoot)
        internal
        returns (uint256 submissionId, uint256 postGas)
    {
        IntmaxRollup.SubBlock[] memory sbs = _makeSubBlocks(subBlockCount);
        uint64 prevBlock = rollup.blockNumber();
        bytes32 prevHash = rollup.blockHashChain();
        bytes32 pin = rollup.pendingChainsPin();

        bytes32[] memory blobHashes = new bytes32[](1);
        blobHashes[0] = keccak256(abi.encodePacked("blob", rollup.nextSubmissionId(), block.number));
        vm.blobhashes(blobHashes);

        submissionId = rollup.nextSubmissionId();
        uint256 g0 = gasleft();
        vm.prank(producer);
        rollup.postBlockAndSubmitGuarded{value: BASE_STAKE + POST_STAKE}(
            sbs,
            keccak256(proofBytes),
            uint32(proofBytes.length),
            stateRoot,
            pin,
            prevBlock,
            prevHash
        );
        postGas = g0 - gasleft();
    }
}

/// @title ExtInM02FraudSingleBatchColdGasCapTest
/// @notice Posts a single 250-subBlock batch in setUp() so `fraudProof(1)` executes
///         in a fresh transaction with cold EIP-2929 storage access.
contract ExtInM02FraudSingleBatchColdGasCapTest is ExtInM02RollupGasBase {
    bytes internal constant INVALID_PROOF = hex"deadbeef";
    bytes32 internal constant CLAIMED_ROOT = bytes32(uint256(0x2222));
    uint256 public subId;
    uint256 public postGas;

    function setUp() public {
        _initRollup(14_500_000);
        (subId, postGas) = _postBatch(250, INVALID_PROOF, CLAIMED_ROOT);
        assertLt(postGas, EIP_7825_TX_GAS_CAP, "250-subBlock post must fit under EIP-7825");
        vm.prank(challenger);
        rollup.attestProofData(subId, INVALID_PROOF, "");
    }

    function test_singleBatchColdRollbackExceedsEip7825() public {
        emit log_named_uint("Single 250-subBlock post gas", postGas);
        IntmaxRollup.ValidityPublicInputs memory pis = IntmaxRollup.ValidityPublicInputs({
            initialBlockNumber: 0,
            initialBlockChain: rollup.blockHashChainAt(0),
            initialExtCommitment: rollup.latestFinalizedStateRoot(),
            finalBlockNumber: rollup.blockNumber(),
            finalBlockChain: rollup.blockHashChainAt(rollup.blockNumber()),
            finalExtCommitment: CLAIMED_ROOT,
            prover: challenger
        });

        // Under EIP-7825 (16,777,216 gas), fraudProof(1) OOGs in _rollbackBatch
        // even though fraudVerdictCompact returns MLE_INVALID.
        vm.prank(challenger);
        (bool ok,) = address(rollup).call{gas: EIP_7825_TX_GAS_CAP}(
            abi.encodeCall(IntmaxRollup.fraudProof, (subId, CLAIMED_ROOT, pis, INVALID_PROOF))
        );
        assertFalse(ok, "fraudProof must fail under EIP-7825 gas cap");
        assertEq(rollup.nextSubmissionId(), 2, "submission 1 remains unconvicted");

        // Control: with uncapped gas (25M), the exact same call succeeds and convicts!
        uint256 g0 = gasleft();
        vm.prank(challenger);
        bool convicted = rollup.fraudProof{gas: 25_000_000}(subId, CLAIMED_ROOT, pis, INVALID_PROOF);
        uint256 fraudGas = g0 - gasleft();
        emit log_named_uint("Uncapped fraudProof(1) gas (14.5M MLE + 250-subBlock rollback)", fraudGas);
        assertTrue(convicted, "control must convict with > EIP-7825 gas");
        assertGt(fraudGas, EIP_7825_TX_GAS_CAP, "total gas exceeds EIP-7825");
    }
}

/// @title ExtInM02FraudStackedTimeoutColdGasCapTest
/// @notice Posts Submission 1 at T=100 and stacks 10 batches of 200 sub-blocks each
///         at T+3590..T+3599 in setUp() so `fraudProof(1, ..., "")` executes in a
///         fresh transaction with cold EIP-2929 storage access.
contract ExtInM02FraudStackedTimeoutColdGasCapTest is ExtInM02RollupGasBase {
    function setUp() public {
        _initRollup(0);
        vm.roll(100);
        (uint256 sub1,) = _postBatch(1, hex"cafe", bytes32(uint256(0x3333)));
        assertEq(sub1, 1);

        // Stack 10 batches of 200 sub-blocks (= 2,000 sub-blocks) just before Sub 1's timeout
        for (uint256 k = 0; k < 10; k++) {
            vm.roll(100 + 3590 + k);
            (, uint256 pg) = _postBatch(200, hex"cafe", bytes32(uint256(0x4000 + k)));
            assertLt(pg, EIP_7825_TX_GAS_CAP, "each 200-subBlock post fits under EIP-7825");
        }
        assertEq(rollup.nextSubmissionId(), 12);

        // Even if admin revokes producer at T + 3600:
        rollup.setBlockProducer(producer, false);
    }

    function test_stackedTimeoutRemovalColdExceedsEip7825() public {
        // At T + 3601, Sub 1 IS timed out (> 100 + 3600),
        // but proof-free timeout removal `fraudProof(1, ..., "")` OOGs under EIP-7825!
        vm.roll(100 + FINALIZE_DEADLINE_BLOCKS + 1);
        IntmaxRollup.ValidityPublicInputs memory emptyPis;

        vm.prank(challenger);
        (bool okTimeout1,) = address(rollup).call{gas: EIP_7825_TX_GAS_CAP}(
            abi.encodeCall(IntmaxRollup.fraudProof, (1, bytes32(0), emptyPis, ""))
        );
        assertFalse(okTimeout1, "proof-free timeout removal of Sub 1 OOGs under EIP-7825");
        assertEq(rollup.nextSubmissionId(), 12, "all 11 unfinalized submissions remain stuck");

        // None of the stacked suffix submissions (2..11) have timed out yet
        // (submittedAtBlock >= 3690 => timeout at block 7291, ~24h after T=100).
        vm.prank(challenger);
        bool removedSub2 = rollup.fraudProof(2, bytes32(0), emptyPis, "");
        assertFalse(removedSub2, "Sub 2 cannot be removed by timeout until T + 3590 + 3601");

        // Control: measure actual cold gas of proof-free timeout removal of Sub 1.
        uint256 g0 = gasleft();
        vm.prank(challenger);
        bool removedUncapped = rollup.fraudProof{gas: 40_000_000}(1, bytes32(0), emptyPis, "");
        uint256 timeoutGas = g0 - gasleft();
        emit log_named_uint("Uncapped proof-free timeout fraudProof(1) gas (2001 sub-blocks, cold)", timeoutGas);
        assertTrue(removedUncapped, "uncapped timeout removal succeeds");
        assertGt(timeoutGas, EIP_7825_TX_GAS_CAP, "proof-free timeout removal exceeds EIP-7825");
    }
}
