# Secure Log Management with Blockchain

Final-year project (cybersecurity and blockchain). Logs are encrypted and kept off-chain. Hashes and index roots are kept on a local blockchain, so that changes to the stored logs can be detected.

Base paper: Li et al., "A secure and efficient log storage and query framework based on blockchain", Computer Networks, 2024.

## Features

| | Feature | Main files |
|---|---|---|
| B1 | AES encryption off-chain, hashes on-chain | `store_logs.py`, `secure.py`, `chain_batches.py`, `contracts/BatchStore.sol` |
| B2 | AWTFIDF keyword extraction and inverted index | `keywords.py` |
| B3 | MART (keyword) and MBT (time range) trees with proofs | `mart.py`, `mbt.py`, `contracts/IndexRoots.sol` |
| B4 | Attribute-based access control | `contracts/AccessControl.sol`, `access_demo.py`, `retrieve.py` |
| E1 | Name the edited, deleted, inserted or moved log | `detect.py` |
| E2 | Batch size follows the log arrival rate | `batching.py` |
| E3 | Scheduled checks, alerts and tamper reports | `monitor.py` |
| E4 | Repair damaged logs from a backup, checked against the chain | `recover.py` |
| E5 | Record each tamper report's hash on the chain | `ledger.py`, `contracts/ReportLog.sol` |

E1 to E5 are our additions. The base paper does not have E1, E3, E4 or E5. Its MBT changes node size with log density, while E2 changes the on-chain batch size.

## Requirements

- Ubuntu (we use WSL on Windows)
- Python 3 (tested with 3.14) and Node.js 22 or newer
- No GPU and no paid services

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
npm install
npx hardhat build
mkdir -p data
wget -O data/OpenSSH_2k.log https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log
```

Keys are created on the first run in `keys/`. Creating the Diffie-Hellman parameters can take a few minutes. Keys and databases are not stored in Git.

## Run

Terminal 1, leave it running:

```bash
npx hardhat node
```

Terminal 2 (activate `.venv` in every new terminal):

```bash
python setup_all.py
python detect.py snapshot
```

Run these two again after every restart of the node.

## Demo commands

```bash
# Integrity checks
python store_logs.py verify
python chain_batches.py check
python detect.py check

# Search (times are in UTC)
python search.py analyst failed password --start "2025-12-10 06:55:46" --end "2025-12-10 07:55:46"
python search.py intern failed --start "2025-12-10 06:55:46" --end "2025-12-10 07:55:46"   # refused

# A dishonest search result is rejected
python mart.py tamper failed
python mbt.py tamper "2025-12-10 06:55:46" "2025-12-10 07:55:46"

# Access control cases
python retrieve.py
```

Tampering demo:

```bash
rm -f logs.db.bak
python monitor.py --every 10      # keep this running
python attack.py edit             # in another terminal
python attack.py delete
python attack.py insert
python attack.py move
python attack.py restore
```

Reports are saved in `reports/`, and the monitor records each report's hash on the chain.

```bash
python ledger.py verify           # shows OK, CHANGED, MISSING or NOT ON THE CHAIN
```

Recovery (make the backup while the data is clean):

```bash
python recover.py backup
python attack.py delete
python recover.py repair
python detect.py check
```

## Experiments

These use the full OpenSSH log.

```bash
wget -O data/SSH.tar.gz "https://zenodo.org/records/8196385/files/SSH.tar.gz?download=1"
tar -xzf data/SSH.tar.gz -C data

python scale.py 100000      # run the system and the four attacks
python measure.py 100000    # time, storage and gas -> results/measure.csv
python plot.py              # graphs
python compare.py 100000    # base system against base plus our features
```

Use 1000, 10000 and 100000 for the three sizes. These scripts replace the current database, so run `setup_all.py` and `detect.py snapshot` again afterwards.

## Results

Measured on one laptop with a local Hardhat chain, at 100,000 logs.

| Measure | Result |
|---|---|
| Verified search (one word, one hour) | 1.95 s |
| Plain scan of all logs, no proof or access control | about 1 s |
| Logs to examine after a deletion, base / ours | 48,652 / 1 (average of 50 attacks) |
| Gas for all batches, fixed 100 / adaptive | 130.1 / 177.7 million |
| Average wait to reach the chain, fixed 100 / adaptive | 90.8 / 34.5 s |
| Attack to alert, checking every 10 s | 42.8 s average |

At 2,000 logs, repairing took about 1.7 to 2.2 s, and recording one report cost about 96,000 to 113,000 gas.

Here "base" means fixed batches of 100 logs, which is our choice.

## Differences from the paper

- MART and MBT are built in Python. Their roots are stored on-chain.
- 1 is added to IDF, because the paper's formula gave no weight to words found in every batch.
- MART insertion was rewritten, and MBT was designed by us where the paper gives no algorithm.
- MBT leaves hash the time, sequence number and log hash.
- Values the paper does not give (weights, window, keywords per batch, batch size, roles) are our choices.
- The log generator and server run in one program, with simple signed certificates.

## Limitations

- Only the top 40 keywords of each batch are indexed, so a search can miss batches.
- The log files have no year, so we assume 2025.
- Private keys are stored unencrypted on the laptop.
- The monitor works only while it is running and cannot protect against an attacker who controls it.
- If the backup is also lost or damaged, tampering is detected but cannot be repaired.
- Report records use the chain's clock, which can run ahead on Hardhat. Restarting the node erases them.
- Used access grants are forgotten when the server program restarts.
- The blockchain is a local test chain.

## Dataset

OpenSSH logs from [Loghub](https://github.com/logpai/loghub). Please cite Loghub if you use them.
