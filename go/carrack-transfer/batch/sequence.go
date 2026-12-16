// Package batch provides source-neutral finite batch planning primitives.
package batch

import "errors"

type SequenceLane struct {
	Index        uint64 `json:"index"`
	Start        uint64 `json:"start"`
	EndExclusive uint64 `json:"end_exclusive"`
	MemberCount  uint64 `json:"member_count"`
	BatchCount   uint64 `json:"batch_count"`
}

type SequenceLanePlan struct {
	Start        uint64         `json:"start"`
	EndExclusive uint64         `json:"end_exclusive"`
	BatchMembers uint64         `json:"batch_members"`
	TotalMembers uint64         `json:"total_members"`
	TotalBatches uint64         `json:"total_batches"`
	Lanes        []SequenceLane `json:"lanes"`
}

// PlanSequenceLanes splits one half-open ordered sequence into adjacent lanes.
// Every non-final lane ends on a batch boundary relative to start.
func PlanSequenceLanes(start, end, batchMembers, laneCount, maximumMembers, maximumLanes uint64) (*SequenceLanePlan, error) {
	if start >= end || batchMembers == 0 || batchMembers > maximumMembers || laneCount == 0 || laneCount > maximumLanes || maximumMembers == 0 || maximumLanes == 0 {
		return nil, errors.New("invalid sequence-lane planning bounds")
	}
	totalMembers := end - start
	totalBatches := (totalMembers + batchMembers - 1) / batchMembers
	if laneCount > totalBatches {
		return nil, errors.New("capacity lane count exceeds batch count")
	}
	base := totalBatches / laneCount
	remainder := totalBatches % laneCount
	lanes := make([]SequenceLane, 0, laneCount)
	cursor := start
	for index := uint64(0); index < laneCount; index++ {
		batches := base
		if index < remainder {
			batches++
		}
		span := batches * batchMembers
		if batchMembers != 0 && span/batchMembers != batches {
			return nil, errors.New("sequence lane span overflow")
		}
		laneEnd := cursor + span
		if laneEnd < cursor || laneEnd > end || index == laneCount-1 {
			laneEnd = end
		}
		lanes = append(lanes, SequenceLane{
			Index: index + 1, Start: cursor, EndExclusive: laneEnd,
			MemberCount: laneEnd - cursor, BatchCount: batches,
		})
		cursor = laneEnd
	}
	if cursor != end {
		return nil, errors.New("sequence lane plan did not cover the exact range")
	}
	return &SequenceLanePlan{
		Start: start, EndExclusive: end, BatchMembers: batchMembers,
		TotalMembers: totalMembers, TotalBatches: totalBatches, Lanes: lanes,
	}, nil
}
