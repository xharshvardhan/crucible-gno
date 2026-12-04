package safevault

import (
	"chain"
	"testing"
)

func resetVault() {
	balances = make(map[address]int64)
	totalAsset = 0
	totalDep = 0
}

func TestSafeVaultStatefulInvariants(cur realm, t *testing.T) {
	resetVault()
	actors := []address{
		address("g1alice000000000000000000000000000000002"),
		address("g1bob00000000000000000000000000000000003"),
		address("g1charl000000000000000000000000000000004"),
	}
	realmAddr := cur.Address()

	var st uint64 = 424242
	next := func() uint64 {
		st += 0x9e3779b97f4a7c15
		z := st
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		return z ^ (z >> 31)
	}

	for step := 1; step <= 80; step++ {
		actor := actors[int(next()%uint64(len(actors)))]
		testing.SetRealm(testing.NewUserRealm(actor))

		if next()%2 == 0 {
			amt := int64(1 + (next() % 10000))
			testing.IssueCoins(realmAddr, chain.NewCoins(chain.NewCoin("ugnot", amt)))
			testing.SetOriginSend(chain.NewCoins(chain.NewCoin("ugnot", amt)))
			Deposit(cross(cur))
			testing.SetOriginSend(chain.Coins{})
		} else {
			// Probe both valid and invalid (negative/zero/excess) amounts safely.
			// revive() catches expected cross-realm guard panics in GnoVM tests.
			raw := int64(next()%12000) - 2000
			_ = revive(func() {
				Withdraw(cross(cur), raw)
			})
		}

		// Invariant 1: sum of balances == totalAsset
		var sum int64
		for _, a := range actors {
			if balances[a] < 0 {
				t.Fatalf("step %d: negative balance for %s: %d", step, a, balances[a])
			}
			sum += balances[a]
		}
		if sum != TotalAssets() {
			t.Fatalf("step %d: sum(balances)=%d != TotalAssets()=%d", step, sum, TotalAssets())
		}
		// Invariant 2: totalAsset never exceeds cumulative deposits
		if TotalAssets() > totalDep {
			t.Fatalf("step %d: solvency broken: assets=%d > deposited=%d", step, TotalAssets(), totalDep)
		}
	}
}
