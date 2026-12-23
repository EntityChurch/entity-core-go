//go:build mut_checkoutbind

package revision

// REV-CHECKOUT-LEAVES-A-LIVE-WRITE's mutation (FOLLOWING §28.4): checkout
// binds the target over a live write.
func init() { mutCheckoutBind = true }
