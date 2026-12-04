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
