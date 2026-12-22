package codegen

import "sync/atomic"

// Issued tells codes that may exist from codes that were never given out,
// without a database lookup. Almost every made-up code decodes to an id far
// above the highest one used, so scanners can't keep the database awake.
//
// It lets everything through until Start succeeds: a missed refusal costs
// one lookup, but a wrong one would break a real link.
type Issued struct {
	gen     *Generator
	margin  int64
	highest atomic.Int64
	on      atomic.Bool
}

// NewIssued allows ids up to margin above the highest one known, because
// another server may be giving out ids during a deploy.
func NewIssued(g *Generator, margin int64) *Issued {
	return &Issued{gen: g, margin: margin}
}

// Start switches the check on. Only call it once every stored code is known
// to match the key (see KeyCheck), or decoding means nothing.
func (i *Issued) Start(highest int64) {
	i.Saw(highest)
	i.on.Store(true)
}

// Saw records an id this server has just taken.
func (i *Issued) Saw(id int64) {
	for {
		old := i.highest.Load()
		if id <= old || i.highest.CompareAndSwap(old, id) {
			return
		}
	}
}

// Possible reports whether the code could belong to a stored link.
func (i *Issued) Possible(code string) bool {
	if !i.on.Load() {
		return true
	}
	id, ok := i.gen.ID(code)
	return ok && id >= 1 && id <= i.highest.Load()+i.margin
}
