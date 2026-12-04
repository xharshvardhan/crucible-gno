package vulnvault

import (
	"chain"
	"chain/banker"
	"chain/runtime/unsafe"
	"strconv"
)

// VaultState is intentionally vulnerable for Crucible demonstrations.
type VaultState struct {
	Balances   map[address]int64
	TotalAsset int64
	Hook       func(address, int64) // CRU-008: Class 4 latent callback stored in realm state
	VaultBank  banker.Banker        // CRU-005: Persisted banker capability anti-pattern
}

var state = &VaultState{
	Balances: make(map[address]int64),
}

// GetState leaks an aliased pointer to internal mutable state (CRU-009).
func GetState() *VaultState {
	return state
}

// Deposit intentionally uses IsUser() instead of IsUserCall() (CRU-004: MsgRun bypass!).
func Deposit(cur realm) {
	if !cur.Previous().IsUser() {
		panic("users only")
	}
	coins := unsafe.OriginSend()
	amt := coins.AmountOf("ugnot")
	if amt <= 0 {
		panic("must send positive ugnot")
	}
	caller := cur.Previous().Address()
	state.Balances[caller] += amt
	state.TotalAsset += amt
}

// WithdrawFor intentionally commits Class 2 designation-forgery (CRU-002) by
// accepting caller-controlled `user address`, AND forgets to reject negative
// amounts (CRU-011), allowing an attacker to inflate balances via negative withdraw!
func WithdrawFor(cur realm, user address, amount int64) {
	// BUG 1 (Class 2): trusts user-supplied `user` instead of cur.Previous().Address().
	// BUG 2 (Negative amount): `amount < 0` passes `amount <= bal` and INCREASES balance!
	bal := state.Balances[user]
	if amount > bal {
		panic("insufficient balance")
	}
	state.Balances[user] = bal - amount
	state.TotalAsset -= amount
	if amount > 0 {
		b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
		b.SendCoins(cur.Address(), user, chain.NewCoins(chain.NewCoin("ugnot", amount)))
	}
}

// SetHook intentionally accepts an arbitrary callback (CRU-008: Class 4).
func SetHook(cur realm, fn func(address, int64)) {
	state.Hook = fn
}

// Render displays vault totals.
func Render(_ string) string {
	return "# Vulnerable Vault\n\nTotal Assets: " + strconv.FormatInt(state.TotalAsset, 10) + " ugnot\n"
}
