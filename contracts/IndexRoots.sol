// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// Keeps the root of each search tree on-chain
contract IndexRoots {
    address public immutable owner;
    bytes32 public martRoot;
    bytes32 public mbtRoot;  // used in step 12

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not the log server");
        _;
    }

    function setMartRoot(bytes32 root) external onlyOwner {
        martRoot = root;
    }

    function setMbtRoot(bytes32 root) external onlyOwner {
        mbtRoot = root;
    }
}
