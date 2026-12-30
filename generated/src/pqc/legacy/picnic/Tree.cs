namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

internal partial class Tree {
	private static readonly Logger LOG = Logger.GetLogger((typeof(Tree)).GetName());

	private const int MAX_SEED_SIZE_BYTES = 32;

	//    private final int MAX_AUX_BYTES;
	private int depth;

	/* The depth of the tree */
	internal byte[][] nodes;

	/* The data for each node */
	private int dataSize;

	/* The size data at each node, in bytes */
	private bool[] haveNode;

	/* If we have the data (seed or hash) for node i, haveSeed[i] is 1 */
	private bool[] exists;

	/* Since the tree is not always complete, nodes marked 0 don't exist */
	private int numNodes;

	/* The total number of nodes in the tree */
	private int numLeaves;

	/* The total number of leaves in the tree */
	private PicnicEngine engine;

	protected internal virtual byte[][] GetLeaves() {
		return this.nodes;
	}

	protected internal virtual uint GetLeavesOffset() {
		return unchecked((uint)(this.numNodes - this.numLeaves));
	}

	public Tree(PicnicEngine engine, uint numLeaves, int dataSize) {
		int numLeaves_ = unchecked((int)(numLeaves));
		this.engine = engine;
		//        MAX_AUX_BYTES = ((PicnicEngine.LOWMC_MAX_AND_GATES + PicnicEngine.LOWMC_MAX_KEY_BITS) / 8 + 1);
		this.depth = Utils.Ceil_log2(numLeaves_) + 1;
		this.numNodes = ((1 << (this.depth)) - 1) - ((1 << (this.depth - 1)) - numLeaves_);
		/* Num nodes in complete - number of missing leaves */
		this.numLeaves = numLeaves_;
		this.dataSize = dataSize;
		this.nodes = Arrays.New<byte>(this.numNodes, dataSize);
		for (int i = 0; i < this.numNodes; i++) {
			this.nodes[i] = new byte[dataSize];
		}
		this.haveNode = new bool[this.numNodes];
		/* Depending on the number of leaves, the tree may not be complete */
		this.exists = new bool[this.numNodes];
		/* Set leaves */
		global::Org.BouncyCastle.Utilities.Arrays.Fill(this.exists, this.numNodes - this.numLeaves, this.numNodes, true);
		for (int i = this.numNodes - this.numLeaves; i > 0; i--) {
			if (Exists(unchecked((uint)(2 * i + 1))) || Exists(unchecked((uint)(2 * i + 2)))) {
				this.exists[i] = true;
			}
		}
		this.exists[0] = true;
	}

	/* Create a Merkle tree by hashing up all nodes.
	 * leafData must have length this.numNodes, but some may be NULL. */
	protected internal virtual void BuildMerkleTree(byte[][] leafData, byte[] salt) {
		int firstLeaf = this.numNodes - this.numLeaves;
		/* Copy data to the leaves. The actual data being committed to has already been
		 * hashed, according to the spec. */
		for (int i = 0; i < this.numLeaves; i++) {
			if (leafData[i] != null) {
				JavaSystem.Arraycopy(leafData[i], 0, this.nodes[firstLeaf + i], 0, this.dataSize);
				this.haveNode[firstLeaf + i] = true;
			}
		}
		/* Starting at the leaves, work up the tree, computing the hashes for intermediate nodes */
		for (int i = this.numNodes; i > 0; i--) {
			ComputeParentHash(unchecked((uint)(i)), salt);
		}
	}

	/* verifyMerkleTree: verify for each leaf that is set */
	protected internal virtual int VerifyMerkleTree(byte[][] leafData, byte[] salt) {
		int firstLeaf = this.numNodes - this.numLeaves;
		/* Copy the leaf data, where we have it. The actual data being committed to has already been
		 * hashed, according to the spec. */
		for (int i = 0; i < this.numLeaves; i++) {
			if (leafData[i] != null) {
				if (this.haveNode[firstLeaf + i]) {
					return -1;
					/* A leaf was assigned from the prover for a node we've recomputed */
				}
				if (leafData[i] != null) {
					JavaSystem.Arraycopy(leafData[i], 0, this.nodes[firstLeaf + i], 0, this.dataSize);
					this.haveNode[firstLeaf + i] = true;
				}
			}
		}
		/* At this point the tree has some of the leaves, and some intermediate nodes
		 * Work up the tree, computing all nodes we don't have that are missing. */
		for (int i = this.numNodes; i > 0; i--) {
			ComputeParentHash(unchecked((uint)(i)), salt);
		}
		/* Fail if the root was not computed. */
		if (!this.haveNode[0]) {
			return -1;
		}
		return 0;
	}

	protected internal virtual int ReconstructSeeds(uint[] hideList, uint hideListSize, byte[] input, uint inputLen, byte[] salt, uint repIndex) {
		int[] hideList_ = ((int[])(object)hideList);
		int hideListSize_ = unchecked((int)(hideListSize));
		int inputLen_ = unchecked((int)(inputLen));
		int repIndex_ = unchecked((int)(repIndex));
		int ret = 0;
		//        if (inputLen > INT_MAX) {
		//            return -1;
		//        }
		int inLen = inputLen_;
		int[] revealedSize = new int[1];
		revealedSize[0] = 0;
		int[] revealed = ((int[])(object)this.GetRevealedNodes((uint[])(object)(hideList_), unchecked((uint)(hideListSize_)), (uint[])(object)(revealedSize)));
		for (int i = 0; i < revealedSize[0]; i++) {
			inLen -= engine.seedSizeBytes;
			if (inLen < 0) {
				return -1;
			}
			JavaSystem.Arraycopy(input, i * engine.seedSizeBytes, this.nodes[revealed[i]], 0, engine.seedSizeBytes);
			this.haveNode[revealed[i]] = true;
		}
		ExpandSeeds(salt, unchecked((uint)(repIndex_)));
		return ret;
	}

	/* Serialze the missing nodes that the verifier will require to check commitments for non-missing leaves */
	protected internal virtual byte[] OpenMerkleTree(uint[] missingLeaves, uint missingLeavesSize, int[] outputSizeBytes) {
		int[] missingLeaves_ = ((int[])(object)missingLeaves);
		int missingLeavesSize_ = unchecked((int)(missingLeavesSize));
		int[] revealedSize = new int[1];
		int[] revealed = ((int[])(object)this.GetRevealedMerkleNodes((uint[])(object)(missingLeaves_), unchecked((uint)(missingLeavesSize_)), (uint[])(object)(revealedSize)));
		/* Serialize output */
		outputSizeBytes[0] = revealedSize[0] * this.dataSize;
		byte[] output = new byte[outputSizeBytes[0]];
		byte[] outputBase = output;
		for (int i = 0; i < revealedSize[0]; i++) {
			JavaSystem.Arraycopy(this.nodes[revealed[i]], 0, output, i * this.dataSize, this.dataSize);
		}
		return outputBase;
	}

	/* Returns the number of bytes written to output */
	private uint[] GetRevealedNodes(uint[] hideList, uint hideListSize, uint[] outputSize) {
		int[] hideList_ = ((int[])(object)hideList);
		int hideListSize_ = unchecked((int)(hideListSize));
		int[] outputSize_ = ((int[])(object)outputSize);
		/* Compute paths up from hideList to root, store as sets of nodes */
		int pathLen = this.depth - 1;
		/* pathSets[i][0...hideListSize] stores the nodes in the path at depth i
		 * for each of the leaf nodes in hideListSize */
		int[][] pathSets = Arrays.New<int>(pathLen, hideListSize_);
		/* Compute the paths back to the root */
		for (int i = 0; i < hideListSize_; i++) {
			int pos = 0;
			int node = hideList_[i] + (this.numNodes - this.numLeaves);
			/* input lists leaf indexes, translate to nodes */
			pathSets[pos][i] = node;
			pos++;
			while ((node = unchecked((int)(GetParent(unchecked((uint)(node)))))) != 0) {
				pathSets[pos][i] = node;
				pos++;
			}
		}
		/* Determine seeds to reveal */
		int[] revealed = new int[this.numLeaves];
		int revealedPos = 0;
		for (int d = 0; d < pathLen; d++) {
			for (int i = 0; i < hideListSize_; i++) {
				if (!HasSibling(unchecked((uint)(pathSets[d][i])))) {
					continue;
				}
				int sibling = unchecked((int)(GetSibling(unchecked((uint)(pathSets[d][i])))));
				if (!Contains((uint[])(object)(pathSets[d]), unchecked((uint)(hideListSize_)), unchecked((uint)(sibling)))) {
					// Determine the seed to reveal
					while (!HasRightChild(unchecked((uint)(sibling))) && !IsLeafNode(unchecked((uint)(sibling)))) {
						sibling = 2 * sibling + 1;
						// sibling = leftChild(sibling)
					}
					// Only reveal if we haven't already
					if (!Contains((uint[])(object)(revealed), unchecked((uint)(revealedPos)), unchecked((uint)(sibling)))) {
						revealed[revealedPos] = sibling;
						revealedPos++;
					}
				}
			}
		}
		//        free(pathSets[0]);
		//        free(pathSets);
		outputSize_[0] = revealedPos;
		return (uint[])(object)(revealed);
	}

	private uint GetSibling(uint node) {
		int node_ = unchecked((int)(node));
		//        assert(node < this.numNodes);
		//        assert(node != 0);
		//        assert(hasSibling(tree, node));
		if (IsLeftChild(unchecked((uint)(node_)))) {
			if (node_ + 1 < this.numNodes) {
				return unchecked((uint)(node_ + 1));
			}
			else {
				LOG.Fine("getSibling: request for node with not sibling");
				return unchecked((uint)(0));
			}
		}
		else {
			return unchecked((uint)(node_ - 1));
		}
	}

	private bool IsLeafNode(uint node) {
		int node_ = unchecked((int)(node));
		return (2 * node_ + 1 >= this.numNodes);
	}

	private bool HasSibling(uint node) {
		int node_ = unchecked((int)(node));
		if (!Exists(unchecked((uint)(node_)))) {
			return false;
		}
		if (IsLeftChild(unchecked((uint)(node_))) && !Exists(unchecked((uint)(node_ + 1)))) {
			return false;
		}
		return true;
	}

	protected internal virtual uint RevealSeedsSize(uint[] hideList, uint hideListSize) {
		int[] hideList_ = ((int[])(object)hideList);
		int hideListSize_ = unchecked((int)(hideListSize));
		int[] numNodesRevealed = new int[1];
		numNodesRevealed[0] = 0;
		//        int[] revealed =
		GetRevealedNodes((uint[])(object)(hideList_), unchecked((uint)(hideListSize_)), (uint[])(object)(numNodesRevealed));
		return unchecked((uint)(numNodesRevealed[0] * engine.seedSizeBytes));
	}

	protected internal virtual int RevealSeeds(uint[] hideList, uint hideListSize, byte[] output, int outputSize) {
		int[] hideList_ = ((int[])(object)hideList);
		int hideListSize_ = unchecked((int)(hideListSize));
		//        byte[] outputBase = Arrays.clone(output);
		int[] revealedSize = new int[1];
		revealedSize[0] = 0;
		//        if (outputSize > Integer.MAX_VALUE)
		//        {
		//            return -1;
		//        }
		int outLen = outputSize;
		int[] revealed = ((int[])(object)GetRevealedNodes((uint[])(object)(hideList_), unchecked((uint)(hideListSize_)), (uint[])(object)(revealedSize)));
		for (int i = 0; i < revealedSize[0]; i++) {
			outLen -= engine.seedSizeBytes;
			if (outLen < 0) {
				LOG.Fine("Insufficient sized buffer provided to revealSeeds");
				return 0;
			}
			JavaSystem.Arraycopy(this.nodes[revealed[i]], 0, output, i * engine.seedSizeBytes, engine.seedSizeBytes);
		}
		return output.Length - outLen;
	}

	protected internal virtual uint OpenMerkleTreeSize(uint[] missingLeaves, uint missingLeavesSize) {
		int[] missingLeaves_ = ((int[])(object)missingLeaves);
		int missingLeavesSize_ = unchecked((int)(missingLeavesSize));
		int[] revealedSize = new int[1];
		//        int[] revealed =
		GetRevealedMerkleNodes((uint[])(object)(missingLeaves_), unchecked((uint)(missingLeavesSize_)), (uint[])(object)(revealedSize));
		return unchecked((uint)(revealedSize[0] * engine.digestSizeBytes));
	}

	/* Note that we never output the root node */
	private uint[] GetRevealedMerkleNodes(uint[] missingLeaves, uint missingLeavesSize, uint[] outputSize) {
		int[] missingLeaves_ = ((int[])(object)missingLeaves);
		int missingLeavesSize_ = unchecked((int)(missingLeavesSize));
		int[] outputSize_ = ((int[])(object)outputSize);
		int firstLeaf = this.numNodes - this.numLeaves;
		bool[] missingNodes = new bool[this.numNodes];
		/* Mark leaves that are missing */
		for (int i = 0; i < missingLeavesSize_; i++) {
			missingNodes[firstLeaf + missingLeaves_[i]] = true;
		}
		/* For the nonleaf nodes, if both leaves are missing, mark it as missing too */
		int lastNonLeaf = unchecked((int)(GetParent(unchecked((uint)(this.numNodes - 1)))));
		for (int i = lastNonLeaf; i > 0; i--) {
			if (!Exists(unchecked((uint)(i)))) {
				continue;
			}
			if (Exists(unchecked((uint)(2 * i + 2)))) {
				if (missingNodes[2 * i + 1] && missingNodes[2 * i + 2]) {
					missingNodes[i] = true;
				}
			}
			else {
				if (missingNodes[2 * i + 1]) {
					missingNodes[i] = true;
				}
			}
		}
		/* For each missing leaf node, add the highest missing node on the path
		 * back to the root to the set to be revealed */
		int[] revealed = new int[this.numLeaves];
		int pos = 0;
		for (int i = 0; i < missingLeavesSize_; i++) {
			int node = missingLeaves_[i] + firstLeaf;
			/* input is leaf indexes, translate to nodes */
			do {
				if (!missingNodes[unchecked((int)(GetParent(unchecked((uint)(node)))))]) {
					if (!Contains((uint[])(object)(revealed), unchecked((uint)(pos)), unchecked((uint)(node)))) {
						revealed[pos] = node;
						pos++;
					}
					break;
				}
			} while ((node = unchecked((int)(GetParent(unchecked((uint)(node)))))) != 0);
		}
		// free(missingNodes);
		outputSize_[0] = pos;
		return (uint[])(object)(revealed);
	}

	private bool Contains(uint[] list, uint len, uint value) {
		int[] list_ = ((int[])(object)list);
		int len_ = unchecked((int)(len));
		int value_ = unchecked((int)(value));
		for (int i = 0; i < len_; i++) {
			if (list_[i] == value_) {
				return true;
			}
		}
		return false;
	}

	private void ComputeParentHash(uint child, byte[] salt) {
		int child_ = unchecked((int)(child));
		if (!Exists(unchecked((uint)(child_)))) {
			return;
		}
		int parent = unchecked((int)(GetParent(unchecked((uint)(child_)))));
		if (this.haveNode[parent]) {
			return;
		}
		/* Compute the hash for parent, if we have everything */
		if (!this.haveNode[2 * parent + 1]) {
			return;
		}
		if (Exists(unchecked((uint)(2 * parent + 2))) && !this.haveNode[2 * parent + 2]) {
			return;
		}
		/* Compute parent data = H(left child data || [right child data] || salt || parent idx) */
		engine.digest.Update(unchecked((byte)(3)));
		engine.digest.BlockUpdate(this.nodes[2 * parent + 1], 0, engine.digestSizeBytes);
		if (HasRightChild(unchecked((uint)(parent)))) {
			/* One node may not have a right child when there's an odd number of leaves */
			engine.digest.BlockUpdate(this.nodes[2 * parent + 2], 0, engine.digestSizeBytes);
		}
		engine.digest.BlockUpdate(salt, 0, PicnicEngine.saltSizeBytes);
		engine.digest.BlockUpdate(Pack.IntToLittleEndian(parent), 0, 2);
		engine.digest.OutputFinal(this.nodes[parent], 0, engine.digestSizeBytes);
		this.haveNode[parent] = true;
	}

	protected internal virtual byte[] GetLeaf(uint leafIndex) {
		int leafIndex_ = unchecked((int)(leafIndex));
		//        assert(leafIndex < this.numLeaves);
		int firstLeaf = this.numNodes - this.numLeaves;
		return this.nodes[firstLeaf + leafIndex_];
	}

	/* addMerkleNodes: deserialize and add the data for nodes provided by the committer */
	protected internal virtual int AddMerkleNodes(uint[] missingLeaves, uint missingLeavesSize, byte[] input, uint inputSize) {
		int[] missingLeaves_ = ((int[])(object)missingLeaves);
		int missingLeavesSize_ = unchecked((int)(missingLeavesSize));
		int inputSize_ = unchecked((int)(inputSize));
		//        assert(missingLeavesSize < this.numLeaves);
		//        if (inputSize > INT_MAX) {
		//            return -1;
		//        }
		int intLen = inputSize_;
		int[] revealedSize = new int[1];
		revealedSize[0] = 0;
		int[] revealed = ((int[])(object)GetRevealedMerkleNodes((uint[])(object)(missingLeaves_), unchecked((uint)(missingLeavesSize_)), (uint[])(object)(revealedSize)));
		//        assert(!contains(revealed, revealedSize[0], 0));
		/* Deserialize input */
		for (int i = 0; i < revealedSize[0]; i++) {
			intLen -= this.dataSize;
			if (intLen < 0) {
				return -1;
			}
			JavaSystem.Arraycopy(input, i * this.dataSize, this.nodes[revealed[i]], 0, this.dataSize);
			this.haveNode[revealed[i]] = true;
		}
		if (intLen != 0) {
			return -1;
		}
		return 0;
	}

	protected internal virtual void GenerateSeeds(byte[] rootSeed, byte[] salt, uint repIndex) {
		int repIndex_ = unchecked((int)(repIndex));
		this.nodes[0] = rootSeed;
		this.haveNode[0] = true;
		this.ExpandSeeds(salt, unchecked((uint)(repIndex_)));
	}

	private void ExpandSeeds(byte[] salt, uint repIndex) {
		int repIndex_ = unchecked((int)(repIndex));
		byte[] tmp = new byte[2 * MAX_SEED_SIZE_BYTES];
		/* Walk the tree, expanding seeds where possible. Compute children of
		 * non-leaf nodes. */
		int lastNonLeaf = unchecked((int)(GetParent(unchecked((uint)(this.numNodes - 1)))));
		for (int i = 0; i <= lastNonLeaf; i++) {
			if (!this.haveNode[i]) {
				continue;
			}
			HashSeed(tmp, this.nodes[i], salt, unchecked((byte)(1)), unchecked((uint)(repIndex_)), unchecked((uint)(i)));
			if (!this.haveNode[2 * i + 1]) {
				/* left child = H_left(seed_i || salt || t || i) */
				JavaSystem.Arraycopy(tmp, 0, this.nodes[2 * i + 1], 0, engine.seedSizeBytes);
				this.haveNode[2 * i + 1] = true;
			}
			/* The last non-leaf node will only have a left child when there are an odd number of leaves */
			if (Exists(unchecked((uint)(2 * i + 2))) && !this.haveNode[2 * i + 2]) {
				/* right child = H_right(seed_i || salt || t || i)  */
				JavaSystem.Arraycopy(tmp, engine.seedSizeBytes, this.nodes[2 * i + 2], 0, engine.seedSizeBytes);
				this.haveNode[2 * i + 2] = true;
			}
		}
	}

	private void HashSeed(byte[] digest_arr, byte[] inputSeed, byte[] salt, byte hashPrefix, uint repIndex, uint nodeIndex) {
		int repIndex_ = unchecked((int)(repIndex));
		int nodeIndex_ = unchecked((int)(nodeIndex));
		engine.digest.Update(hashPrefix);
		engine.digest.BlockUpdate(inputSeed, 0, engine.seedSizeBytes);
		engine.digest.BlockUpdate(salt, 0, PicnicEngine.saltSizeBytes);
		engine.digest.BlockUpdate(Pack.ShortToLittleEndian((short)(repIndex_ & 0xffff)), 0, 2);
		//todo check endianness
		engine.digest.BlockUpdate(Pack.ShortToLittleEndian((short)(nodeIndex_ & 0xffff)), 0, 2);
		//todo check endianness
		engine.digest.OutputFinal(digest_arr, 0, 2 * engine.seedSizeBytes);
		//        System.out.println("hash: " + Hex.toHexString(digest_arr));
	}

	private bool IsLeftChild(uint node) {
		int node_ = unchecked((int)(node));
		//        assert(node != 0);
		return (node_ % 2 == 1);
	}

	private bool HasRightChild(uint node) {
		int node_ = unchecked((int)(node));
		return (2 * node_ + 2 < this.numNodes && (Exists(unchecked((uint)(node_)))));
	}

	internal virtual bool HasLeftChild(Tree tree, int node) {
		return (2 * node + 1 < this.numNodes);
	}

	private uint GetParent(uint node) {
		int node_ = unchecked((int)(node));
		//        assert(node != 0);
		if (IsLeftChild(unchecked((uint)(node_)))) {
			return unchecked((uint)((node_ - 1) / 2));
		}
		return unchecked((uint)((node_ - 2) / 2));
	}

	private bool Exists(uint i) {
		int i_ = unchecked((int)(i));
		if (i_ >= this.numNodes) {
			return false;
		}
		return this.exists[i_];
	}
}
