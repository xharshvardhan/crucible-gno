#!/usr/bin/env bash
set -euo pipefail

# Deploy Crucible pure package (p/...) and Arena realm (r/...) to Gno.land Onyx Testnet (onyx-1).
# Optionally seeds the deployed Arena realm with an initial registration, Proof-of-Fuzzing
# attestation, and escrowed ugnot invariant challenge (SEED=1, enabled by default).
#
# Prerequisites:
#   1. gnokey v1.8.1 installed (in PATH or ~/.local/bin/gnokey)
#   2. A funded Onyx testnet key (claim ugnot at https://faucet.gno.land)
#
# Usage:
#   KEY_NAME=crucible-onyx NAMESPACE=g1youraddress ./scripts/deploy_onyx.sh
#   SEED=0 KEY_NAME=crucible-onyx NAMESPACE=g1youraddress ./scripts/deploy_onyx.sh

KEY_NAME="${KEY_NAME:?Set KEY_NAME to your local gnokey key name}"
NAMESPACE="${NAMESPACE:?Set NAMESPACE to your Gno address (g1...) or registered username}"
RPC="${RPC:-https://rpc.onyx.testnets.gno.land:443}"
CHAIN_ID="${CHAIN_ID:-onyx-1}"
MAX_DEPOSIT="${MAX_DEPOSIT:-50000000ugnot}"
SEED="${SEED:-1}"

if [[ -z "${GNOKEY:-}" ]]; then
  if command -v gnokey >/dev/null 2>&1; then
    GNOKEY="$(command -v gnokey)"
  elif [[ -x "${HOME}/.local/bin/gnokey" ]]; then
    GNOKEY="${HOME}/.local/bin/gnokey"
  else
    echo "error: gnokey not found in PATH or ~/.local/bin/gnokey" >&2
    exit 1
  fi
fi

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TMP_DEPLOY="$(mktemp -d)"
trap 'rm -rf "$TMP_DEPLOY"' EXIT

P_PKG="gno.land/p/${NAMESPACE}/crucible"
R_PKG="gno.land/r/${NAMESPACE}/crucible"

echo "==> Preparing deployment copies for namespace: ${NAMESPACE}"
cp -R "${ROOT_DIR}/gno/p/crucible" "${TMP_DEPLOY}/p_crucible"
cp -R "${ROOT_DIR}/gno/r/crucible" "${TMP_DEPLOY}/r_crucible"

# Rewrite module paths in gnomod.toml, test imports, and gnoweb links for the target namespace
sed -i.bak "s|gno.land/p/crucible/fuzz|${P_PKG}|g" "${TMP_DEPLOY}/p_crucible/gnomod.toml"
sed -i.bak "s|gno.land/r/crucible/arena|${R_PKG}|g" "${TMP_DEPLOY}/r_crucible/gnomod.toml"
sed -i.bak "s|gno.land/p/crucible/fuzz|${P_PKG}|g" "${TMP_DEPLOY}/r_crucible/arena_test.gno"
sed -i.bak "s|/r/crucible/arena|/r/${NAMESPACE}/crucible|g" "${TMP_DEPLOY}/r_crucible/render.gno"
rm -f "${TMP_DEPLOY}"/*/*.bak

echo "==> [1/2] Deploying pure Gno fuzzing library: ${P_PKG}"
"${GNOKEY}" maketx addpkg \
  -pkgpath "${P_PKG}" \
  -pkgdir "${TMP_DEPLOY}/p_crucible" \
  -gas-fee 1000000ugnot \
  -gas-wanted 10000000 \
  -max-deposit "${MAX_DEPOSIT}" \
  -broadcast \
  -chainid "${CHAIN_ID}" \
  -remote "${RPC}" \
  "${KEY_NAME}"

echo "==> [2/2] Deploying Crucible Arena realm: ${R_PKG}"
"${GNOKEY}" maketx addpkg \
  -pkgpath "${R_PKG}" \
  -pkgdir "${TMP_DEPLOY}/r_crucible" \
  -gas-fee 1000000ugnot \
  -gas-wanted 15000000 \
  -max-deposit "${MAX_DEPOSIT}" \
  -broadcast \
  -chainid "${CHAIN_ID}" \
  -remote "${RPC}" \
  "${KEY_NAME}"

if [[ "${SEED}" == "1" ]]; then
  echo "==> [Seed 1/3] RegisterRealm for ${R_PKG}"
  "${GNOKEY}" maketx call \
    -pkgpath "${R_PKG}" \
    -func RegisterRealm \
    -args "${R_PKG}" \
    -args "b1bc44159005972b000000000000000000000000000000000000000000000000" \
    -args "https://github.com/xharshvardhan/crucible-gno" \
    -gas-fee 1000000ugnot \
    -gas-wanted 10000000 \
    -broadcast \
    -chainid "${CHAIN_ID}" \
    -remote "${RPC}" \
    "${KEY_NAME}"

  echo "==> [Seed 2/3] SubmitReport (Proof-of-Fuzzing attestation for ${R_PKG})"
  "${GNOKEY}" maketx call \
    -pkgpath "${R_PKG}" \
    -func SubmitReport \
    -args "${R_PKG}" \
    -args "b1bc44159005972b000000000000000000000000000000000000000000000000" \
    -args "20261218" \
    -args "1000" \
    -args "5" \
    -args "3" \
    -args "true" \
    -args "" \
    -args "" \
    -gas-fee 1000000ugnot \
    -gas-wanted 10000000 \
    -broadcast \
    -chainid "${CHAIN_ID}" \
    -remote "${RPC}" \
    "${KEY_NAME}"

  echo "==> [Seed 3/3] CreateChallenge (1 GNOT escrowed invariant bounty on ${R_PKG})"
  "${GNOKEY}" maketx call \
    -pkgpath "${R_PKG}" \
    -func CreateChallenge \
    -args "${R_PKG}" \
    -args "EscrowTotal() always equals the exact sum of OPEN challenge rewards across all multi-actor transitions" \
    -args "seed=20261218" \
    -send 1000000ugnot \
    -gas-fee 1000000ugnot \
    -gas-wanted 10000000 \
    -broadcast \
    -chainid "${CHAIN_ID}" \
    -remote "${RPC}" \
    "${KEY_NAME}"
fi

echo ""
echo "Deployment complete!"
echo "  Pure Package : https://onyx.testnets.gno.land/p/${NAMESPACE}/crucible"
echo "  Arena Realm  : https://onyx.testnets.gno.land/r/${NAMESPACE}/crucible"
echo "  Leaderboard  : https://onyx.testnets.gno.land/r/${NAMESPACE}/crucible:leaderboard"
