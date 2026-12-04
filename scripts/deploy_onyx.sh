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
SKIP_P="${SKIP_P:-0}"
EMPTY_PASS="${EMPTY_PASS:-0}"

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

run_gnokey() {
  local sub1="$1" sub2="$2"
  shift 2
  if [[ "${EMPTY_PASS}" == "1" ]]; then
    printf '\n' | "${GNOKEY}" "${sub1}" "${sub2}" -insecure-password-stdin "$@"
  else
    "${GNOKEY}" "${sub1}" "${sub2}" "$@"
  fi
}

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
sed -i.bak "s|gno.land/r/crucible/crucible|${R_PKG}|g" "${TMP_DEPLOY}/r_crucible/gnomod.toml"
sed -i.bak "s|gno.land/p/crucible/fuzz|${P_PKG}|g" "${TMP_DEPLOY}/r_crucible/arena_test.gno"
sed -i.bak "s|/r/crucible/arena|/r/${NAMESPACE}/crucible|g" "${TMP_DEPLOY}/r_crucible/render.gno"
rm -f "${TMP_DEPLOY}"/*/*.bak

if [[ "${SKIP_P}" != "1" ]]; then
  echo "==> [1/2] Deploying pure Gno fuzzing library: ${P_PKG}"
  run_gnokey maketx addpkg \
    -pkgpath "${P_PKG}" \
    -pkgdir "${TMP_DEPLOY}/p_crucible" \
    -gas-fee 500000ugnot \
    -gas-wanted 50000000 \
    -max-deposit "${MAX_DEPOSIT}" \
    -broadcast \
    -chainid "${CHAIN_ID}" \
    -remote "${RPC}" \
    "${KEY_NAME}"
else
  echo "==> [1/2] Skipping pure package deploy (SKIP_P=1): ${P_PKG}"
fi

echo "==> [2/2] Deploying Crucible Arena realm: ${R_PKG}"
run_gnokey maketx addpkg \
  -pkgpath "${R_PKG}" \
  -pkgdir "${TMP_DEPLOY}/r_crucible" \
  -gas-fee 500000ugnot \
  -gas-wanted 80000000 \
  -max-deposit "${MAX_DEPOSIT}" \
  -broadcast \
  -chainid "${CHAIN_ID}" \
  -remote "${RPC}" \
  "${KEY_NAME}"

if [[ "${SEED}" == "1" ]]; then
  SRC_HASH=""
  if [[ -x "${ROOT_DIR}/bin/crucible" ]]; then
    SRC_HASH="$("${ROOT_DIR}/bin/crucible" fetch "${R_PKG}" --rpc "${RPC}" 2>/dev/null | awk '/Source SHA-256:/ {print $3}' || true)"
  fi
  if [[ -z "${SRC_HASH}" ]]; then
    SRC_HASH="$(cat "${TMP_DEPLOY}/r_crucible"/*.gno "${TMP_DEPLOY}/r_crucible/gnomod.toml" | shasum -a 256 | awk '{print $1}')"
  fi
  echo "==> Computed live Source SHA-256 for ${R_PKG}: ${SRC_HASH}"

  echo "==> [Seed 1/3] RegisterRealm for ${R_PKG}"
  run_gnokey maketx call \
    -pkgpath "${R_PKG}" \
    -func RegisterRealm \
    -args "${R_PKG}" \
    -args "${SRC_HASH}" \
    -args "https://github.com/xharshvardhan/crucible-gno" \
    -gas-fee 100000ugnot \
    -gas-wanted 10000000 \
    -max-deposit "${MAX_DEPOSIT}" \
    -broadcast \
    -chainid "${CHAIN_ID}" \
    -remote "${RPC}" \
    "${KEY_NAME}"

  echo "==> [Seed 2/3] SubmitReport (Proof-of-Fuzzing attestation for ${R_PKG})"
  run_gnokey maketx call \
    -pkgpath "${R_PKG}" \
    -func SubmitReport \
    -args "${R_PKG}" \
    -args "${SRC_HASH}" \
    -args "20261218" \
    -args "1000" \
    -args "5" \
    -args "3" \
    -args "true" \
    -args "" \
    -args "" \
    -gas-fee 100000ugnot \
    -gas-wanted 10000000 \
    -max-deposit "${MAX_DEPOSIT}" \
    -broadcast \
    -chainid "${CHAIN_ID}" \
    -remote "${RPC}" \
    "${KEY_NAME}"

  echo "==> [Seed 3/3] CreateChallenge (1 GNOT escrowed invariant bounty on ${R_PKG})"
  run_gnokey maketx call \
    -pkgpath "${R_PKG}" \
    -func CreateChallenge \
    -args "${R_PKG}" \
    -args "EscrowTotal() always equals the exact sum of OPEN challenge rewards across all multi-actor transitions" \
    -args "seed=20261218" \
    -send 1000000ugnot \
    -gas-fee 100000ugnot \
    -gas-wanted 10000000 \
    -max-deposit "${MAX_DEPOSIT}" \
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
