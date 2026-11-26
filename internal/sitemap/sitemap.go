// Package sitemap arranges captured flows into a per-host tree of URL paths,
// giving a structural view of a target (which endpoints exist, nested under
// their directories) rather than a flat request log.
package sitemap

import (
	"sort"
	"strings"
	"sync"

	"github.com/vexar/vexar/internal/proxy"
)

// Node is one entry in the tree. A node with a Method is an observed endpoint
// (a request was made to exactly its Path); interior directory nodes have no
// Method. Count is the number of observed requests at or below the node.
type Node struct {
	Name       string  `json:"name"` // path segment label, or the host at the root
	Scheme     string  `json:"scheme"`
	Host       string  `json:"host"`
	Path       string  `json:"path"`             // full path from the host root ("/api/users")
	URL        string  `json:"url,omitempty"`    // full URL, when this node is an endpoint
	Method     string  `json:"method,omitempty"` // last observed method at this exact path
	StatusCode int     `json:"statusCode,omitempty"`
	FlowID     int64   `json:"flowId,omitempty"`
	Count      int     `json:"count"`
	Children   []*Node `json:"children,omitempty"`
}

// Build groups flows by scheme://host and returns one root Node per host, each
// holding the path tree beneath it. Roots and children are sorted by name for
// stable rendering.
func Build(flows []*proxy.Flow) []*Node {
	roots := map[string]*Node{}
	var order []string

	for _, f := range flows {
		hostKey := f.Scheme + "://" + f.Host
		root, ok := roots[hostKey]
		if !ok {
			root = &Node{Name: f.Host, Scheme: f.Scheme, Host: f.Host, Path: "/"}
			roots[hostKey] = root
			order = append(order, hostKey)
		}
		insert(root, f, hostKey)
	}

	out := make([]*Node, 0, len(order))
	for _, k := range order {
		out = append(out, roots[k])
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			return out[i].Scheme < out[j].Scheme
		}
		return out[i].Name < out[j].Name
	})
	for _, r := range out {
		sortTree(r)
	}
	return out
}

// insert walks a flow's path segments from root, creating directory nodes as
// needed and marking the final node as an endpoint.
func insert(root *Node, f *proxy.Flow, hostKey string) {
	root.Count++
	path := pathOnly(f.Path)
	segments := splitPath(path)

	cur := root
	var built strings.Builder
	for _, seg := range segments {
		built.WriteByte('/')
		built.WriteString(seg)
		child := findChild(cur, seg)
		if child == nil {
			child = &Node{Name: seg, Scheme: f.Scheme, Host: f.Host, Path: built.String()}
			cur.Children = append(cur.Children, child)
		}
		child.Count++
		cur = child
	}
	// cur is the node for the flow's exact path (root itself when path is "/").
	// Record endpoint metadata; the highest flow ID (most recent) wins.
	if f.ID >= cur.FlowID {
		cur.Method = f.Method
		cur.StatusCode = f.StatusCode
		cur.FlowID = f.ID
		cur.URL = f.URL
	}
}

func findChild(n *Node, name string) *Node {
	for _, c := range n.Children {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func sortTree(n *Node) {
	sort.Slice(n.Children, func(i, j int) bool { return n.Children[i].Name < n.Children[j].Name })
	for _, c := range n.Children {
		sortTree(c)
	}
}

// pathOnly strips the query string; the tree is keyed on path structure.
func pathOnly(p string) string {
	if before, _, ok := strings.Cut(p, "?"); ok {
		return before
	}
	return p
}

const maxPathDepth = 16

// splitPath breaks "/api/users/42" into ["api","users","42"], dropping empty
// segments so a trailing slash doesn't create a blank node, capped at maxPathDepth.
func splitPath(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	parts := strings.Split(p, "/")
	if len(parts) > maxPathDepth {
		collapsed := strings.Join(parts[maxPathDepth-1:], "/")
		parts = append(parts[:maxPathDepth-1], collapsed)
	}
	return parts
}

const (
	maxSiteMapHosts        = 250
	maxSiteMapNodesPerHost = 2500
)

// Index maintains an incremental, concurrency-safe site map tree updated per
// flow in O(path depth) rather than rebuilding from the full history store.
type Index struct {
	mu        sync.RWMutex
	roots     map[string]*Node
	hostOrder []string
	nodeCount map[string]int
}

// NewIndex returns an empty incremental site map index.
func NewIndex() *Index {
	return &Index{
		roots:     map[string]*Node{},
		nodeCount: map[string]int{},
	}
}

// Clear resets all indexed nodes.
func (idx *Index) Clear() {
	idx.mu.Lock()
	idx.roots = map[string]*Node{}
	idx.hostOrder = nil
	idx.nodeCount = map[string]int{}
	idx.mu.Unlock()
}

// Rebuild replaces the index from a flow snapshot bounded by host/node caps.
func (idx *Index) Rebuild(flows []*proxy.Flow) {
	tmp := NewIndex()
	for _, f := range flows {
		if f != nil {
			tmp.addLocked(f)
		}
	}
	idx.mu.Lock()
	idx.roots = tmp.roots
	idx.hostOrder = tmp.hostOrder
	idx.nodeCount = tmp.nodeCount
	idx.mu.Unlock()
}

// Add inserts a single captured flow incrementally.
func (idx *Index) Add(f *proxy.Flow) {
	if idx == nil || f == nil {
		return
	}
	idx.mu.Lock()
	idx.addLocked(f)
	idx.mu.Unlock()
}

func (idx *Index) addLocked(f *proxy.Flow) {
	if idx.roots == nil {
		idx.roots = map[string]*Node{}
	}
	if idx.nodeCount == nil {
		idx.nodeCount = map[string]int{}
	}
	hostKey := f.Scheme + "://" + f.Host
	if _, exists := idx.roots[hostKey]; !exists {
		for len(idx.hostOrder) >= maxSiteMapHosts {
			evict := idx.hostOrder[0]
			idx.hostOrder = idx.hostOrder[1:]
			delete(idx.roots, evict)
			delete(idx.nodeCount, evict)
		}
		idx.hostOrder = append(idx.hostOrder, hostKey)
	}
	if idx.nodeCount[hostKey] >= maxSiteMapNodesPerHost {
		if root := idx.roots[hostKey]; root != nil {
			root.Count++
		}
		return
	}
	beforeNodes := 0
	if root := idx.roots[hostKey]; root != nil {
		beforeNodes = countNodes(root)
	}
	insertRoot(idx.roots, f)
	if root := idx.roots[hostKey]; root != nil && beforeNodes == 0 {
		idx.nodeCount[hostKey] = countNodes(root)
	} else if root != nil {
		idx.nodeCount[hostKey] += max(0, countNodes(root)-beforeNodes)
	}
}

func countNodes(n *Node) int {
	if n == nil {
		return 0
	}
	total := 1
	for _, c := range n.Children {
		total += countNodes(c)
	}
	return total
}

// PruneToHosts removes sitemap hosts no longer present in retained history.
func (idx *Index) PruneToHosts(activeHostKeys map[string]bool) {
	if idx == nil {
		return
	}
	idx.mu.Lock()
	defer idx.mu.Unlock()
	kept := idx.hostOrder[:0]
	for _, k := range idx.hostOrder {
		if activeHostKeys[k] {
			kept = append(kept, k)
		} else {
			delete(idx.roots, k)
			delete(idx.nodeCount, k)
		}
	}
	idx.hostOrder = kept
}

// Roots returns a sorted snapshot of the tree, optionally filtered by URL scope.
func (idx *Index) Roots(filter func(scheme, host, path string) bool) []*Node {
	if idx == nil {
		return []*Node{}
	}
	idx.mu.RLock()
	out := make([]*Node, 0, len(idx.roots))
	for _, root := range idx.roots {
		if cloned := cloneFiltered(root, filter); cloned != nil {
			out = append(out, cloned)
		}
	}
	idx.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			return out[i].Scheme < out[j].Scheme
		}
		return out[i].Name < out[j].Name
	})
	for _, r := range out {
		sortTree(r)
	}
	return out
}

func insertRoot(roots map[string]*Node, f *proxy.Flow) {
	hostKey := f.Scheme + "://" + f.Host
	root, ok := roots[hostKey]
	if !ok {
		root = &Node{Name: f.Host, Scheme: f.Scheme, Host: f.Host, Path: "/"}
		roots[hostKey] = root
	}
	insert(root, f, hostKey)
}

func cloneFiltered(n *Node, filter func(scheme, host, path string) bool) *Node {
	if n == nil {
		return nil
	}
	var children []*Node
	for _, c := range n.Children {
		if cc := cloneFiltered(c, filter); cc != nil {
			children = append(children, cc)
		}
	}
	selfMatches := filter == nil || (n.Method != "" && filter(n.Scheme, n.Host, n.Path))
	if !selfMatches && len(children) == 0 {
		return nil
	}
	cp := *n
	cp.Children = children
	return &cp
}
