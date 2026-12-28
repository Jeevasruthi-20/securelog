import json
from pathlib import Path

from web3 import Web3

from record import LogRecord

# 1. Connect to the local blockchain started by "npx hardhat node"
w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))
if not w3.is_connected():
    raise SystemExit("No blockchain found. Run 'npx hardhat node' first.")
w3.eth.default_account = w3.eth.accounts[0]  # free test account

# 2. Load the compiled contract (made by "npx hardhat build")
path = Path("artifacts/contracts/LogStore.sol/LogStore.json")
compiled = json.loads(path.read_text())

# 3. Deploy it
Factory = w3.eth.contract(abi=compiled["abi"], bytecode=compiled["bytecode"])
receipt = w3.eth.wait_for_transaction_receipt(Factory.constructor().transact())
contract = w3.eth.contract(address=receipt.contractAddress, abi=compiled["abi"])

# 4. Hash one log and store the hash
log = LogRecord(1, 1798428600, "server1", "Failed password for root from 10.0.0.5")
log_hash = bytes.fromhex(log.record_hash())
tx = contract.functions.storeHash(log.seq, log_hash).transact()
gas = w3.eth.wait_for_transaction_receipt(tx).gasUsed

# 5. Read it back and compare
on_chain = contract.functions.getHash(log.seq).call()
print("computed:", log_hash.hex())
print("on chain:", on_chain.hex())
print("gas used:", gas)
print("MATCH" if on_chain == log_hash else "MISMATCH")
