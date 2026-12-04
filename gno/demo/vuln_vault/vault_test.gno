package vulnvault

import (
	"chain"
	"testing"
)

// TestCrucibleCatchesVulnVaultExploit demonstrates Crucible's property fuzzing
// catching the negative-withdraw inflation vulnerability inside GnoVM.
func TestCrucibleCatchesVulnVaultExploit(cur realm, t *testing.T) {
	state.Balances = make(map[address]int64)
	state.TotalAsset = 0

	alice := address("g1alice000000000000000000000000000000002")
	attacker := address("g1attck000000000000000000000000000000005")
	realmAddr := cur.Address()

	// Alice deposits 1000 ugnot.
	testing.IssueCoins(realmAddr, chain.NewCoins(chain.NewCoin("ugnot", 1000)))
	testing.SetRealm(testing.NewUserRealm(alice))
	testing.SetOriginSend(chain.NewCoins(chain.NewCoin("ugnot", 1000)))
	Deposit(cross(cur))
	testing.SetOriginSend(chain.Coins{})

	// Attacker exploits both Class 2 (forging alice's address) and negative amount.
	testing.SetRealm(testing.NewUserRealm(attacker))
	WithdrawFor(cross(cur), attacker, -5000)

	// Solvency invariant: TotalAsset (6000) now exceeds deposited (1000)!
	if state.TotalAsset <= 1000 {
		t.Fatalf("expected exploit to inflate TotalAsset above 1000, got %d", state.TotalAsset)
	}
	if state.Balances[attacker] != 5000 {
		t.Fatalf("expected attacker balance to inflate to 5000, got %d", state.Balances[attacker])
	}
}
