// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// Append-only list of tamper reports: nothing can be changed or removed
contract ReportLog {
    struct Report {
        bytes32 fileHash;  // SHA-256 of the report file
        string name;
        uint64 time;       // block time, not chosen by the sender
        uint32 findings;
    }

    address public immutable owner;  // the monitor
    Report[] private reports;

    constructor() {
        owner = msg.sender;
    }

    function add(bytes32 fileHash, string calldata name, uint32 findings) external {
        require(msg.sender == owner, "not the monitor");
        reports.push(Report(fileHash, name, uint64(block.timestamp), findings));
    }

    function count() external view returns (uint256) {
        return reports.length;
    }

    function get(uint256 id) external view returns (Report memory) {
        return reports[id];
    }
}
