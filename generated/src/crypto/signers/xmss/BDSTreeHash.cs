namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

internal partial class BdsTreeHash {
	private XmssNode tailNode;

	private readonly int initialHeight;

	private int height;

	private int nextIndex;

	private bool initialized;

	private bool finished;

	internal BdsTreeHash(int initialHeight) {
		this.initialHeight = initialHeight;
		initialized = false;
		finished = false;
	}

	internal BdsTreeHash(int initialHeight, int height, int nextIndex, bool initialized, bool finished, XmssNode tailNode) {
		this.initialHeight = initialHeight;
		this.height = height;
		this.nextIndex = nextIndex;
		this.initialized = initialized;
		this.finished = finished;
		this.tailNode = tailNode;
	}

	internal virtual void Initialize(int nextIndex) {
		tailNode = null;
		height = initialHeight;
		this.nextIndex = nextIndex;
		initialized = true;
		finished = false;
	}

	/// <summary>Take this tree hash instance one leaf further (RFC 8391 sec. 4.1.6 algorithm 10).</summary>
	/// <param name="otsAddress">
	/// the 32-byte encoding of the OTS hash address the tree starts at. This
	///                   writes the OTS address word of it, naming the leaf below, and WOTSPlus the
	///                   three words after that; the only caller is the walk in
	///                   <c>BDS.nextAuthenticationPath</c>, over the copy it owns, and it calls
	///                   this several times running - each of which names its own leaf here before
	///                   anything is derived from the encoding.
	/// </param>
	internal virtual void Update(Stack<XmssNode> stack, WotsPlus wotsPlus, byte[] publicSeed, byte[] secretSeed, byte[] otsAddress) {
		if (finished || !initialized) {
			throw new System.InvalidOperationException("finished or not initialized");
		}
		/* prepare addresses */
		Pack.IntToBigEndian(nextIndex, otsAddress, XmssAddress.OTS_ADDRESS_OFFSET);
		/* the leaf's own two addresses, taken from the tree its encoding names and then named for
		 * the same leaf a second and a third time */
		byte[] lTreeAddress = XmssAddress.SubtreeAddressOf(otsAddress, XmssAddress.LTREE_TYPE);
		Pack.IntToBigEndian(nextIndex, lTreeAddress, XmssAddress.LTREE_ADDRESS_OFFSET);
		byte[] hashTreeAddress = XmssAddress.SubtreeAddressOf(otsAddress, XmssAddress.HASH_TREE_TYPE);
		Pack.IntToBigEndian(nextIndex, hashTreeAddress, XmssAddress.TREE_INDEX_OFFSET);
		/* the two words of that encoding this climb moves, kept alongside it so stepping one is an
		 * increment rather than a read back out of the bytes */
		int hashTreeHeight = 0;
		int hashTreeIndex = nextIndex;
		/* and one pair of working buffers for every node hashed below; see
		 * XMSSNodeUtil.randomizeHash for why one pair serves a whole walk */
		int n = wotsPlus.GetParams().GetTreeDigestSize();
		byte[] nodeKey = new byte[n];
		byte[] nodeMask = new byte[2 * n];
		/* calculate leaf node */
		wotsPlus.ImportSecretKey(secretSeed, otsAddress, publicSeed);
		WotsPlusPublicKeyParameters wotsPlusPublicKey = wotsPlus.GetPublicKey(otsAddress);
		XmssNode node = XmssNodeUtil.LTree(wotsPlus, wotsPlusPublicKey, lTreeAddress, nodeKey, nodeMask);
		while (!stack.IsEmpty() && stack.Peek().GetHeight() == node.GetHeight() && stack.Peek().GetHeight() != initialHeight) {
			hashTreeIndex = (hashTreeIndex - 1) / 2;
			Pack.IntToBigEndian(hashTreeIndex, hashTreeAddress, XmssAddress.TREE_INDEX_OFFSET);
			node = XmssNodeUtil.RandomizeHash(wotsPlus, stack.Pop(), node, hashTreeAddress, nodeKey, nodeMask);
			node = node.IncrementHeight();
			Pack.IntToBigEndian(++hashTreeHeight, hashTreeAddress, XmssAddress.TREE_HEIGHT_OFFSET);
		}
		if (tailNode == null) {
			tailNode = node;
		}
		else {
			if (tailNode.GetHeight() == node.GetHeight()) {
				hashTreeIndex = (hashTreeIndex - 1) / 2;
				Pack.IntToBigEndian(hashTreeIndex, hashTreeAddress, XmssAddress.TREE_INDEX_OFFSET);
				node = XmssNodeUtil.RandomizeHash(wotsPlus, tailNode, node, hashTreeAddress, nodeKey, nodeMask);
				node = node.IncrementHeight();
				tailNode = node;
				// the last step of the same climb the loop above makes - parent, hash, then name
				// the level above. This is the final climb, so nothing reads the result; it is
				// kept so both merges read alike and so the code still matches the unconditional
				// increment that closes the loop of RFC 8391 sec. 4.1.6 algorithm 9. The address
				// names the height of the children, so the hash above is at the right level.
				Pack.IntToBigEndian(++hashTreeHeight, hashTreeAddress, XmssAddress.TREE_HEIGHT_OFFSET);
			}
			else {
				stack.Push(node);
			}
		}
		if (tailNode.GetHeight() == initialHeight) {
			finished = true;
		}
		else {
			height = node.GetHeight();
			nextIndex++;
		}
	}

	internal virtual int GetHeight() {
		if (!initialized || finished) {
			return Integer.MAX_VALUE;
		}
		return height;
	}

	internal virtual int GetIndexLeaf() {
		return nextIndex;
	}

	internal virtual int GetInitialHeight() {
		return initialHeight;
	}

	internal virtual int GetRawHeight() {
		return height;
	}

	internal virtual void SetNode(XmssNode node) {
		tailNode = node;
		height = node.GetHeight();
		if (height == initialHeight) {
			finished = true;
		}
	}

	internal virtual bool IsFinished() {
		return finished;
	}

	internal virtual bool IsInitialized() {
		return initialized;
	}

	public virtual XmssNode GetTailNode() {
		return tailNode;
	}

	protected internal virtual BdsTreeHash Clone() {
		BdsTreeHash th = new BdsTreeHash(this.initialHeight);
		th.tailNode = this.tailNode;
		th.height = this.height;
		th.nextIndex = this.nextIndex;
		th.initialized = this.initialized;
		th.finished = this.finished;
		return th;
	}
}
