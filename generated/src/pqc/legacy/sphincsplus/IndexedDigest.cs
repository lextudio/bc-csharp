namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;

internal partial class IndexedDigest {
	internal readonly long idx_tree;

	internal readonly int idx_leaf;

	internal readonly byte[] digest;

	internal IndexedDigest(ulong idx_tree, uint idx_leaf, byte[] digest) {
		long idx_tree_ = unchecked((long)(idx_tree));
		int idx_leaf_ = unchecked((int)(idx_leaf));
		this.idx_tree = idx_tree_;
		this.idx_leaf = idx_leaf_;
		this.digest = digest;
	}
}
