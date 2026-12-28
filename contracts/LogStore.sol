// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

contract LogStore {
    // sequence number => hash of that log
    mapping(uint256 => bytes32) private hashes;

    event HashStored(uint256 indexed seq, bytes32 logHash);

    function storeHash(uint256 seq, bytes32 logHash) external {
        require(logHash != bytes32(0), "empty hash");
        require(hashes[seq] == bytes32(0), "already stored");
        hashes[seq] = logHash;
        emit HashStored(seq, logHash);
    }

    function getHash(uint256 seq) external view returns (bytes32) {
        return hashes[seq];
    }
}
