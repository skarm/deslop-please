package graph

// EdgeCountForTest reads the size without allocating a copy in the benchmarks.
func EdgeCountForTest(g *Graph) int { return len(g.edges) }
