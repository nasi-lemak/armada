package eventchain

import "sort"

func sortCheckpoints(c []Checkpoint) {
	sort.SliceStable(c, func(i, j int) bool { return c[i].Seq < c[j].Seq })
}

func sortByHead(idx []int, c []Checkpoint) {
	sort.SliceStable(idx, func(i, j int) bool { return c[idx[i]].HeadID < c[idx[j]].HeadID })
}
