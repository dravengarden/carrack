package batch

import "testing"

func TestPlanSequenceLanesPreservesExactRange(t *testing.T) {
	t.Parallel()
	plan, err := PlanSequenceLanes(100, 1111, 100, 4, 65536, 256)
	if err != nil {
		t.Fatal(err)
	}
	if plan.TotalBatches != 11 || len(plan.Lanes) != 4 {
		t.Fatalf("unexpected plan: %#v", plan)
	}
	cursor := uint64(100)
	for index, lane := range plan.Lanes {
		if lane.Start != cursor || lane.EndExclusive <= lane.Start {
			t.Fatalf("lane %d is not adjacent", index)
		}
		if index != len(plan.Lanes)-1 && (lane.EndExclusive-100)%100 != 0 {
			t.Fatalf("lane %d is not batch aligned", index)
		}
		cursor = lane.EndExclusive
	}
	if cursor != 1111 {
		t.Fatal("plan did not cover exact end")
	}
}

func TestPlanSequenceLanesFailsClosedOnOverflow(t *testing.T) {
	t.Parallel()
	if _, err := PlanSequenceLanes(1, ^uint64(0), ^uint64(0)-1, 1, ^uint64(0), 1); err == nil {
		t.Fatal("overflowing span was accepted")
	}
}
