#!/usr/bin/env bash
# Reproduce all results. REGTEST ONLY: no mainnet, no real keys, no real coins.
# Needs: Linux x86_64, python3 (stdlib only), gcc, curl.
set -euo pipefail
cd "$(dirname "$0")"
V=32.1; F=bitcoin-$V-x86_64-linux-gnu.tar.gz
if [ ! -d bitcoin-$V ]; then
  curl -sSLO https://bitcoincore.org/bin/bitcoin-core-$V/$F
  curl -sSLO https://bitcoincore.org/bin/bitcoin-core-$V/SHA256SUMS
  grep " $F\$" SHA256SUMS | sha256sum -c -     # hash check only; verify SHA256SUMS.asc yourself for full trust
  tar xzf $F
fi
gcc -O3 -march=native -pthread -o grinder/grind grinder/grind.c
export BITCOIN_BIN=$PWD/bitcoin-$V/bin DATADIR=$PWD/regtest-data
rm -rf "$DATADIR"; mkdir -p "$DATADIR" results
# -minrelaytxfee=2 sat/vB emulates a fee floor that rose after a spend was ground at ~1 sat/vB
"$BITCOIN_BIN/bitcoind" -regtest -datadir="$DATADIR" -daemon -fallbackfee=0.0002 -minrelaytxfee=0.00002 -txindex=1
trap '"$BITCOIN_BIN/bitcoin-cli" -regtest -datadir="$DATADIR" stop >/dev/null 2>&1 || true' EXIT
for i in $(seq 30); do "$BITCOIN_BIN/bitcoin-cli" -regtest -datadir="$DATADIR" getblockchaininfo >/dev/null 2>&1 && break; sleep 1; done
"$BITCOIN_BIN/bitcoin-cli" -regtest -datadir="$DATADIR" createwallet w >/dev/null
(cd hvault && python3 scenarios.py) > results/scenarios.json
# H: three extra regtest nodes in a line (A - B - C, D late), own datadirs under regtest-relay/, ports 18744-18747/18844-18847
(cd hvault && python3 relay.py) > results/relay.json
# I: unconfirmed funding (TRUC rule 2) and witness binding of nVersion, outputs and fee
(cd hvault && python3 scenario_i.py) > results/scenario_i.json
# J: plain CPFP and v2 anchors as alternatives, pinning without TRUC, witness mutation
(cd hvault && python3 scenario_j.py) > results/scenario_j.json
python3 hvault/summarize.py
python3 hvault/check.py
echo "scenarios done: results/scenarios.json"
# Optional, slow (expected ~13 min on 8 cores): benchmark at D=(57,59,59,59,59,59)
if [ "${BENCH:-0}" = 1 ]; then (cd hvault && python3 bench_demo.py); fi
python3 hvault/summarize.py
