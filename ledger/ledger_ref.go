package ledger

// ApplyBatchGo is a plain Go reference implementation of the exact same batch-transfer
// specification, used for differential fuzzing and performance comparison against the
// Viper-verified Aion core.
func ApplyBatchGo(balances []int64, srcs, dsts, amounts []int64, statuses []Status) (int, error) {
	if len(balances) > MaxAccounts || len(srcs) > MaxTxs {
		return 0, ErrInvalidInput
	}
	if len(srcs) != len(dsts) || len(srcs) != len(amounts) || len(srcs) != len(statuses) {
		return 0, ErrInvalidInput
	}
	for _, b := range balances {
		if b < 0 || b > MaxBalance {
			return 0, ErrInvalidInitialBalance
		}
	}
	nAcc := int64(len(balances))
	accepted := 0
	for i := range srcs {
		s, d, amt := srcs[i], dsts[i], amounts[i]
		switch {
		case s < 0 || s >= nAcc || d < 0 || d >= nAcc:
			statuses[i] = StatusInvalidAccount
		case s == d:
			statuses[i] = StatusSelfTransfer
		case amt <= 0 || amt > MaxBalance:
			statuses[i] = StatusInvalidAmount
		case balances[s] < amt:
			statuses[i] = StatusInsufficientFunds
		case MaxBalance-balances[d] < amt:
			statuses[i] = StatusBalanceOverflow
		default:
			balances[s] -= amt
			balances[d] += amt
			statuses[i] = StatusOK
			accepted++
		}
	}
	return accepted, nil
}
