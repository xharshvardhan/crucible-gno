package safevault

import (
	"chain"
	"chain/banker"
	"chain/runtime/unsafe"
	"strconv"
)

// Unexported internal state: no aliased pointers, no persisted banker, no callbacks.
var (
	balances   map[address]int64
	totalAsset int64
	totalDep   int64
)

func init() {
	balances = make(map[address]int64)
}

// Deposit enforces strict EOA-only payment verification (cur.Previous().IsUserCall())
// before reading unsafe.OriginSend(), preventing MsgRun envelope bypass attacks.
func Deposit(cur realm) {
	if !cur.Previous().IsUserCall() {
		panic("safevault: direct EOA MsgCall required")
	}
	coins := unsafe.OriginSend()
	amt := coins.AmountOf("ugnot")
	if amt <= 0 {
		panic("safevault: deposit must be positive")
	}
	caller := cur.Previous().Address()
	balances[caller] += amt
	totalAsset += amt
	totalDep += amt
}

// Withdraw authenticates caller strictly via cur.Previous().Address(), rejects
// non-positive amounts, and applies Checks-Effects-Interactions before SendCoins.
func Withdraw(cur realm, amount int64) {
	if amount <= 0 {
		panic("safevault: amount must be positive")
	}
	caller := cur.Previous().Address()
	bal := balances[caller]
	if amount > bal {
		panic("safevault: insufficient balance")
	}

	// Effects before interactions
	balances[caller] = bal - amount
	totalAsset -= amount

	// Ephemeral banker minted locally, never persisted
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	b.SendCoins(cur.Address(), caller, chain.NewCoins(chain.NewCoin("ugnot", amount)))
}

// BalanceOf returns a value copy of a user's balance.
func BalanceOf(addr address) int64 {
	return balances[addr]
}

// TotalAssets returns total tracked vault assets.
func TotalAssets() int64 {
	return totalAsset
}

// Render displays hardened vault summary.
func Render(_ string) string {
	return "# Safe Vault\n\nTotal Assets: " + strconv.FormatInt(totalAsset, 10) + " ugnot\n"
}
