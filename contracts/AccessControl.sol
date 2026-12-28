// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./BatchStore.sol";

// Attribute-based access control (paper section 4.6, Algorithm 3)
contract AccessControl {
    struct Policy {
        uint8 role;        // who: subject attribute
        uint8 permission;  // what: resource attribute of the batch
        uint8 action;      // how: 1 = read
        uint8 startHour;   // when: environment attribute (UTC)
        uint8 endHour;
    }

    struct Request {
        address user;
        uint256 batchId;
        uint8 action;
        bool granted;
        uint256 time;
    }

    address public immutable admin;
    BatchStore public immutable store;
    mapping(address => uint8) public roleOf;  // 0 = not registered
    Policy[] private policies;
    Request[] public requests;                // every query is recorded

    event AccessRequested(uint256 indexed requestId, address indexed user, bool granted);

    constructor(BatchStore _store) {
        admin = msg.sender;
        store = _store;
    }

    modifier onlyAdmin() {
        require(msg.sender == admin, "admin only");
        _;
    }

    function setRole(address user, uint8 role) external onlyAdmin {
        roleOf[user] = role;
    }

    function addPolicy(Policy calldata p) external onlyAdmin {
        require(p.role != 0 && p.startHour < 24 && p.endHour <= 24, "bad policy");
        policies.push(p);
    }

    // Deny by default; grant at the first policy that matches
    function decide(address user, uint256 batchId, uint8 action) public view returns (bool) {
        uint8 role = roleOf[user];
        if (role == 0) return false;
        uint8 permission = store.getBatch(batchId).permission;
        uint256 hour = (block.timestamp / 3600) % 24;

        for (uint256 i = 0; i < policies.length; i++) {
            Policy storage p = policies[i];
            bool inTime = p.startHour <= p.endHour
                ? hour >= p.startHour && hour < p.endHour
                : hour >= p.startHour || hour < p.endHour;  // past midnight
            if (p.role == role && p.permission == permission && p.action == action && inTime) {
                return true;
            }
        }
        return false;
    }

    // A refusal is recorded too, so this must not revert
    function requestAccess(uint256 batchId, uint8 action) external returns (uint256 id) {
        bool granted = decide(msg.sender, batchId, action);
        id = requests.length;
        requests.push(Request(msg.sender, batchId, action, granted, block.timestamp));
        emit AccessRequested(id, msg.sender, granted);
    }
}
