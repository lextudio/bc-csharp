namespace Org.BouncyCastle.Crypto.Signers.SlhDsa;

using Org.BouncyCastle.Sharpen;

internal partial class IndexedDigest {
	internal readonly long idx_tree;

	internal readonly int idx_leaf;

	internal readonly byte[] m_digest;

	internal IndexedDigest(ulong idx_tree, uint idx_leaf, byte[] digest) {
		long idx_tree_ = unchecked((long)(idx_tree));
		int idx_leaf_ = unchecked((int)(idx_leaf));
		this.idx_tree = idx_tree_;
		this.idx_leaf = idx_leaf_;
		this.m_digest = digest;
	}
}
