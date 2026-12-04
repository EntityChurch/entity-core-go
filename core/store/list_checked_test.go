package store

// Every LocationIndex in this package says when it could not list (core -K
// DRAFT 2 §11.1). A new index that does not implement ListReader fails to
// compile here, rather than listing silently short through ListChecked.
var (
	_ ListReader = (*MemoryLocationIndex)(nil)
	_ ListReader = (*SqliteLocationIndex)(nil)
	_ ListReader = (*NamespacedIndex)(nil)
	_ ListReader = (*NotifyingLocationIndex)(nil)
	_ ListReader = (*overlayIndex)(nil)
)

// The same for a point read (core -K DRAFT 3 §3.3): GetChecked on an index
// that is not a GetReader folds a failure into absence.
var (
	_ GetReader = (*MemoryLocationIndex)(nil)
	_ GetReader = (*SqliteLocationIndex)(nil)
	_ GetReader = (*NamespacedIndex)(nil)
	_ GetReader = (*NotifyingLocationIndex)(nil)
	_ GetReader = (*overlayIndex)(nil)
)

var (
	_ EntityReader = (*MemoryContentStore)(nil)
	_ EntityReader = (*SqliteContentStore)(nil)
	_ EntityReader = (*NotifyingContentStore)(nil)
	_ EntityReader = (*overlayContent)(nil)
)
