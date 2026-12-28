// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

contract BatchStore {
    struct Batch {
        bytes32 root;      // Merkle root of the record hashes
        bytes32 dataHash;  // H(M): hash of the original log lines
        uint64 firstSeq;
        uint64 count;
        uint64 startTime;
        uint64 endTime;
        uint8 permission;  // used by access control in step 8
    }

    address public immutable owner;  // the log server
    uint256 public nextSeq = 1;
    Batch[] private batches;
    mapping(string => uint256[]) private index;  // keyword => batch ids

    event BatchAdded(uint256 indexed id, bytes32 root);

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not the log server");
        _;
    }

    function addBatch(Batch calldata b) external onlyOwner {
        require(b.count > 0, "empty batch");
        require(b.firstSeq == nextSeq, "gap or repeat in sequence");
        require(b.startTime <= b.endTime, "bad time range");
        nextSeq += b.count;
        batches.push(b);
        emit BatchAdded(batches.length - 1, b.root);
    }

    function addKeywords(uint256 id, string[] calldata words) external onlyOwner {
        require(id < batches.length, "no such batch");
        for (uint256 i = 0; i < words.length; i++) {
            index[words[i]].push(id);
        }
    }

    function getBatch(uint256 id) external view returns (Batch memory) {
        return batches[id];
    }

    function batchCount() external view returns (uint256) {
        return batches.length;
    }

    function search(string calldata word) external view returns (uint256[] memory) {
        return index[word];
    }
}
