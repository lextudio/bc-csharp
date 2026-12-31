namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

internal partial class XmssVerifierUtil {
	/// <summary>Compute a root node from a tree signature.</summary>
	/// <param name="messageDigest">Message digest.</param>
	/// <param name="signature">XMSS signature.</param>
	/// <param name="otsAddress">
	/// the 32-byte encoding of the OTS hash address the signing key was at.
	///                      The OTS address word of it names the leaf, and is read out before
	///                      getPublicKeyFromSignature below writes the three words after it.
	/// </param>
	/// <returns>Root node calculated from signature.</returns>
	/// <remarks>
	/// The length check is the verifying half of the pair described on XMSSEngine.wotsSign: a digest
	/// of the wrong length is not rejected downstream but silently truncated by convertToBaseW.
	/// Every messageDigest reaching here is a khf output - HMsg at the two entry points, or a node
	/// this method itself returned one layer down - so it holds a boundary rather than catching a
	/// live path.
	/// </remarks>
	internal static XmssNode GetRootNodeFromSignature(WotsPlus wotsPlus, int height, byte[] messageDigest, XmssReducedSignature signature, byte[] otsAddress, int indexLeaf) {
		if (messageDigest.Length != wotsPlus.GetParams().GetTreeDigestSize()) {
			throw new System.ArgumentException("size of messageDigest needs to be equal to size of digest");
		}
		/* prepare adresses */
		int otsIndex = XmssAddress.OtsAddressOf(otsAddress);
		byte[] lTreeAddress = XmssAddress.SubtreeAddressOf(otsAddress, XmssAddress.LTREE_TYPE);
		Pack.IntToBigEndian(otsIndex, lTreeAddress, XmssAddress.LTREE_ADDRESS_OFFSET);
		byte[] hashTreeAddress = XmssAddress.SubtreeAddressOf(otsAddress, XmssAddress.HASH_TREE_TYPE);
		Pack.IntToBigEndian(otsIndex, hashTreeAddress, XmssAddress.TREE_INDEX_OFFSET);
		/* the tree index of that encoding, kept alongside it as the climb halves it */
		int hashTreeIndex = otsIndex;
		/* and one pair of working buffers for every node hashed below, L-tree and climb alike; see
		 * XMSSNodeUtil.randomizeHash for why one pair serves a whole walk */
		int n = wotsPlus.GetParams().GetTreeDigestSize();
		byte[] nodeKey = new byte[n];
		byte[] nodeMask = new byte[2 * n];
		/*
		 * calculate WOTS+ public key and compress to obtain original leaf hash
		 */
		WotsPlusPublicKeyParameters wotsPlusPK = wotsPlus.GetPublicKeyFromSignature(messageDigest, signature.GetWOTSPlusSignature(), otsAddress);
		XmssNode[] node = new XmssNode[2];
		node[0] = XmssNodeUtil.LTree(wotsPlus, wotsPlusPK, lTreeAddress, nodeKey, nodeMask);
		for (int k = 0; k < height; k++) {
			Pack.IntToBigEndian(k, hashTreeAddress, XmssAddress.TREE_HEIGHT_OFFSET);
			if (JavaMath.Floor(indexLeaf / (1 << k)) % 2 == 0) {
				hashTreeIndex = hashTreeIndex / 2;
				Pack.IntToBigEndian(hashTreeIndex, hashTreeAddress, XmssAddress.TREE_INDEX_OFFSET);
				node[1] = XmssNodeUtil.RandomizeHash(wotsPlus, node[0], signature.GetAuthPath().Get(k), hashTreeAddress, nodeKey, nodeMask);
			}
			else {
				hashTreeIndex = (hashTreeIndex - 1) / 2;
				Pack.IntToBigEndian(hashTreeIndex, hashTreeAddress, XmssAddress.TREE_INDEX_OFFSET);
				node[1] = XmssNodeUtil.RandomizeHash(wotsPlus, signature.GetAuthPath().Get(k), node[0], hashTreeAddress, nodeKey, nodeMask);
			}
			node[1] = node[1].IncrementHeight();
			node[0] = node[1];
		}
		return node[0];
	}
}
