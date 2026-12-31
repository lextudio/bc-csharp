namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using XmssParameters = Org.BouncyCastle.Crypto.Parameters.XmssParameters;

/// <summary>BDS.</summary>
public sealed partial class Bds {
	private readonly WotsPlus wotsPlus;

	private readonly int treeHeight;

	private readonly List<BdsTreeHash> treeHashInstances;

	private readonly int k;

	private XmssNode root;

	private readonly List<XmssNode> authenticationPath;

	private readonly Map<int?, List<XmssNode>> retain;

	private readonly Stack<XmssNode> stack;

	private readonly Map<int?, XmssNode> keep;

	private int index;

	private bool used;

	private int maxIndex;

	/// <summary>
	/// Whether the tree this state walks belongs to a key generated the SP 800-208 way rather than
	/// one BC 1.87 and earlier generated - see <see cref="XmssEngine.IsLegacy"/>. Set from the parameter
	/// set a state is built for, carried through every copy, and written to and read from the
	/// encoding as its version, so a state that reaches a key always says how the key's one-time keys
	/// are derived and, at n = 24, hashed.
	/// </summary>
	/// <remarks>
	/// Transient, and so false after Java deserialization, which is right: the Java serialized form is
	/// only ever read, and every key that carries one was written before BC 1.86, long before a key
	/// could be generated any other way. Keeping it out of the serialized form also leaves that form
	/// exactly as those releases wrote it.
	/// </remarks>
	private bool sp800208;

	/// <summary>Place holder BDS for when state is exhausted.</summary>
	/// <param name="params">tree parameters</param>
	/// <param name="index">the index that has been reached.</param>
	public Bds(XmssParameters @params, int maxIndex, int index) : this(XmssEngine.NewWOTSPlus(@params), @params.Height, @params.GetK(), index) {
		this.maxIndex = maxIndex;
		this.index = index;
		this.used = true;
	}

	/// <summary>Set up constructor.</summary>
	/// <param name="params">tree parameters</param>
	/// <param name="publicSeed">public seed for tree</param>
	/// <param name="secretKeySeed">secret seed for tree</param>
	/// <param name="otsAddress">
	/// the 32-byte encoding of the OTS hash address the tree starts at; read
	///                   and never written, see <c>initialize</c>.
	/// </param>
	internal Bds(XmssParameters @params, byte[] publicSeed, byte[] secretKeySeed, byte[] otsAddress) : this(XmssEngine.NewWOTSPlus(@params), @params.Height, @params.GetK(), ((1 << @params.Height) - 1)) {
		this.Initialize(publicSeed, secretKeySeed, otsAddress);
	}

	/// <summary>Set up constructor for a tree where the original BDS state was lost.</summary>
	/// <param name="params">tree parameters</param>
	/// <param name="publicSeed">public seed for tree</param>
	/// <param name="secretKeySeed">secret seed for tree</param>
	/// <param name="otsAddress">
	/// the 32-byte encoding of the OTS hash address the tree starts at; read
	///                   and never written, see <c>initialize</c>.
	/// </param>
	/// <param name="index">index counter for the state to be at.</param>
	internal Bds(XmssParameters @params, byte[] publicSeed, byte[] secretKeySeed, byte[] otsAddress, int index) : this(XmssEngine.NewWOTSPlus(@params), @params.Height, @params.GetK(), ((1 << @params.Height) - 1)) {
		this.Initialize(publicSeed, secretKeySeed, otsAddress);
		while (this.index < index) {
			this.NextAuthenticationPath(publicSeed, secretKeySeed, otsAddress);
			this.used = false;
		}
	}

	private Bds(WotsPlus wotsPlus, int treeHeight, int k, int maxIndex) {
		this.wotsPlus = wotsPlus;
		this.sp800208 = !wotsPlus.GetParams().HasLegacyKeyDerivation();
		this.treeHeight = treeHeight;
		this.maxIndex = maxIndex;
		this.k = k;
		if (k > treeHeight || k < 2 || ((treeHeight - k) % 2) != 0) {
			throw new System.ArgumentException("illegal value for BDS parameter k");
		}
		authenticationPath = new ArrayList<XmssNode>();
		retain = new TreeMap<int?, List<XmssNode>>();
		stack = new Stack<XmssNode>();
		treeHashInstances = new ArrayList<BdsTreeHash>();
		for (int height = 0; height < (treeHeight - k); height++) {
			treeHashInstances.Add(new BdsTreeHash(height));
		}
		keep = new TreeMap<int?, XmssNode>();
		index = 0;
		this.used = false;
	}

	/// <summary>A state assembled field by field, for a decoder that has just read one.</summary>
	/// <remarks>
	/// <para>
	/// The five collections are adopted rather than copied, so the caller hands them over and must
	/// not go on using them. That is what a decoder is holding: <c>BDSStateCodec.readBDS</c> makes
	/// each of them a node at a time out of the stream and has the only reference to it, so a copy
	/// taken here allocated a second whole traversal state - the five containers, the queues inside
	/// retain and a clone of every tree hash instance - on the path every private key decode takes,
	/// to protect a caller that had nothing left to protect.
	/// </para><para>
	/// The constructors that carry a state on from another one still copy, because there the other
	/// one goes on being used; see <c>BDS(BDS)</c> and the block above the getLive accessors.
	/// </para>
	/// </remarks>
	internal Bds(bool sp800208, int treeHeight, int k, int maxIndex, int index, bool used, XmssNode root, List<XmssNode> authenticationPath, Map<int?, List<XmssNode>> retain, Stack<XmssNode> stack, List<BdsTreeHash> treeHashInstances, Map<int?, XmssNode> keep) {
		this.wotsPlus = null;
		this.sp800208 = sp800208;
		this.treeHeight = treeHeight;
		this.k = k;
		this.maxIndex = maxIndex;
		this.index = index;
		this.used = used;
		this.root = root;
		this.authenticationPath = authenticationPath;
		this.retain = retain;
		this.stack = stack;
		this.treeHashInstances = treeHashInstances;
		this.keep = keep;
		this.Validate();
	}

	/// <summary>
	/// The copy the four "carry on from a previous state" constructors below all make, written
	/// once. Each of them differs from the others only in the WOTS+ instance it ends up with,
	/// whether it keeps the maximum index and the used mark of the state it copies, and what it
	/// does after the copy - so those are the arguments, and the rest is this.
	/// </summary>
	/// <remarks>
	/// They had a copy of the block each, which is how a field added to the traversal state has to
	/// be threaded through four places by hand: that happened once already, for maxIndex, and
	/// missing one of the four leaves that constructor quietly building a state whose new field
	/// never came across. Two of the four end in validate(), which would have caught it, and two -
	/// the plain copy and the one the signer advances through, both on the per signature path - do
	/// not, so the way not to have the problem is to have one copy rather than to check four.
	/// </remarks>
	private Bds(Bds last, WotsPlus wotsPlus, int maxIndex, bool used) {
		this.wotsPlus = wotsPlus;
		this.sp800208 = last.sp800208;
		this.treeHeight = last.treeHeight;
		this.k = last.k;
		this.root = last.root;
		this.authenticationPath = CloneAuthenticationPath(last.authenticationPath);
		this.retain = CloneRetain(last.retain);
		this.stack = CloneStack(last.stack);
		this.treeHashInstances = CloneTreeHashInstances(last.treeHashInstances);
		this.keep = new TreeMap<int?, XmssNode>(last.keep);
		this.index = last.index;
		this.maxIndex = maxIndex;
		this.used = used;
	}

	/// <summary>A plain copy of a state, its WOTS+ instance included where there is one to copy.</summary>
	/// <remarks>
	/// There need not be. The WOTS+ parameters are not part of what a state is serialized as, so a
	/// state that has just been decoded carries none until <see cref="Bds.WithWOTSDigest"/> names the digest
	/// and builds them, and this read them off the state being copied without asking - so copying a
	/// decoded state was a NullPointerException, and the two operations had to be performed in one
	/// order. A copy of a state that has not been given its digest yet is a state that has not been
	/// given its digest yet, and can be given one exactly as the original could.
	/// </remarks>
	internal Bds(Bds last) : this(last, (last.wotsPlus != null) ? new WotsPlus(last.wotsPlus.GetParams()) : null, last.maxIndex, last.used) {
	}

	private Bds(Bds last, byte[] publicSeed, byte[] secretKeySeed, byte[] otsAddress) : this(last, new WotsPlus(last.wotsPlus.GetParams()), last.maxIndex, false) {
		// the state being built is the one after last, and it has signed nothing yet
		this.NextAuthenticationPath(publicSeed, secretKeySeed, otsAddress);
	}

	private Bds(Bds last, DerObjectIdentifier digest, int digestSize) : this(last, NewWOTSPlus(digest, digestSize, last.sp800208), last.maxIndex, last.used) {
		this.Validate();
	}

	private Bds(Bds last, int maxIndex, DerObjectIdentifier digest, int digestSize) : this(last, NewWOTSPlus(digest, digestSize, last.sp800208), maxIndex, last.used) {
		this.Validate();
	}

	/// <summary>
	/// The WOTS+ instance the two constructors that rebuild a state around a named digest make -
	/// a decoded state carries no WOTS+ parameters of its own, so they cannot take last's. An
	/// explicit size is needed for the digests whose output length is not fixed by their name.
	/// Whether the parameters are legacy ones is what the state records rather than what the caller
	/// names: a state is only good for the tree it was built over, and
	/// <see cref="Bds.Validate"/> is what says whether that is the tree of the key it is being
	/// put in.
	/// </summary>
	private static WotsPlus NewWOTSPlus(DerObjectIdentifier digest, int digestSize, bool sp800208) {
		if (digestSize <= 0) {
			digestSize = DigestUtil.GetDigest(digest).GetDigestSize();
		}
		return new WotsPlus(new WotsPlusParameters(digest, digestSize, !sp800208));
	}

	// note use of addAll/clone rather than a shared reference to avoid serialization issues
	private static List<XmssNode> CloneAuthenticationPath(List<XmssNode> authenticationPath) {
		List<XmssNode> clone = new ArrayList<XmssNode>();
		clone.AddAll(authenticationPath);
		return clone;
	}

	private static Map<int?, List<XmssNode>> CloneRetain(Map<int?, List<XmssNode>> retain) {
		Map<int?, List<XmssNode>> clone = new TreeMap<int?, List<XmssNode>>();
		for (Iterator<int?> it = retain.KeySet().Iterator(); it.HasNext(); ) {
			int? key = (int?)it.Next();
			clone.Put(key, new LinkedList<XmssNode>(retain.Get(key)));
		}
		return clone;
	}

	private static Stack<XmssNode> CloneStack(Stack<XmssNode> stack) {
		Stack<XmssNode> clone = new Stack<XmssNode>();
		clone.AddAll(stack);
		return clone;
	}

	private static List<BdsTreeHash> CloneTreeHashInstances(List<BdsTreeHash> treeHashInstances) {
		List<BdsTreeHash> clone = new ArrayList<BdsTreeHash>();
		for (Iterator<object> it = treeHashInstances.Iterator(); it.HasNext(); ) {
			clone.Add(((BdsTreeHash)it.Next()).Clone());
		}
		return clone;
	}

	internal Bds GetNextState(byte[] publicSeed, byte[] secretKeySeed, byte[] otsAddress) {
		return new Bds(this, publicSeed, secretKeySeed, otsAddress);
	}

	/// <summary>
	/// Zeroize the secret material this state retains: the WOTS+ secret key its hash-function
	/// instance imported for the last leaf it processed, which is a future leaf's one-time key
	/// while the tree is not exhausted. The tree nodes are kept - they are not secret. Called when
	/// the enclosing private key is destroyed.
	/// </summary>
	/// <remarks>
	/// The instance can be absent: <c>wotsPlus</c> is transient, so a state that arrived through
	/// Java deserialization carries none until it is rebuilt around the digest its key names.
	/// </remarks>
	internal void ClearSecrets() {
		if (wotsPlus != null) {
			wotsPlus.ClearSecretKeySeed();
		}
	}

	/// <summary>
	/// Walk the whole tree, leaf by leaf, and leave this state holding its root and the
	/// authentication path of leaf zero (RFC 8391 sec. 4.1.6 algorithm 9).
	/// </summary>
	/// <param name="otsAddress">
	/// the 32-byte encoding of the OTS hash address the tree starts at. Read and
	///                   never written: the walk steps a copy of it, because a caller may go on to
	///                   use the same starting address - XMSSEngine.generateMTSignature signs with
	///                   it right after building this state - and the OTS address word of the copy
	///                   ends the walk at the last leaf of the tree.
	/// </param>
	private void Initialize(byte[] publicSeed, byte[] secretSeed, byte[] otsAddress) {
		/* prepare addresses - one encoding each for the whole walk, with the words that change
		 * written into them as it goes. The two below the leaf's are the same tree as it, so they
		 * are taken from its encoding rather than assembled beside it. */
		byte[] leafAddress = Arrays.Clone(otsAddress);
		byte[] lTreeAddress = XmssAddress.SubtreeAddressOf(otsAddress, XmssAddress.LTREE_TYPE);
		byte[] hashTreeAddress = XmssAddress.SubtreeAddressOf(otsAddress, XmssAddress.HASH_TREE_TYPE);
		/* and one pair of working buffers for every node hashed below, L-tree and tree alike; see
		 * XMSSNodeUtil.randomizeHash for why one pair serves a whole walk */
		int n = wotsPlus.GetParams().GetTreeDigestSize();
		byte[] nodeKey = new byte[n];
		byte[] nodeMask = new byte[2 * n];
		/* iterate indexes */
		for (int indexLeaf = 0; indexLeaf < (1 << treeHeight); indexLeaf++) {
			/* generate leaf - the one word of the OTS encoding a leaf is named by, stepped through
			 * the walk's own copy of it the way the two encodings above are stepped. What the
			 * previous leaf's chains left in the three words below it is cleared by
			 * importSecretKey, which says so. */
			Pack.IntToBigEndian(indexLeaf, leafAddress, XmssAddress.OTS_ADDRESS_OFFSET);
			/*
			 * import WOTSPlusSecretKey as its needed to calculate the public
			 * key on the fly
			 */
			wotsPlus.ImportSecretKey(secretSeed, leafAddress, publicSeed);
			WotsPlusPublicKeyParameters wotsPlusPublicKey = wotsPlus.GetPublicKey(leafAddress);
			Pack.IntToBigEndian(indexLeaf, lTreeAddress, XmssAddress.LTREE_ADDRESS_OFFSET);
			XmssNode node = XmssNodeUtil.LTree(wotsPlus, wotsPlusPublicKey, lTreeAddress, nodeKey, nodeMask);
			// the two words of the hash tree encoding the climb below moves, kept beside it so
			// that stepping one is an increment rather than a read back out of the bytes. They
			// are named for the encoding rather than for the field, because this class's own
			// treeHeight is the height of the whole tree - which the loop below reads to decide
			// what is retained - and a local of that name here would hide it silently.
			//
			// The height goes back to 0 for the new leaf rather than being carried over: the loop
			// walks it up, so leaving it where the previous leaf finished would start each leaf
			// at that height.
			int hashTreeHeight = 0;
			int hashTreeIndex = indexLeaf;
			Pack.IntToBigEndian(hashTreeHeight, hashTreeAddress, XmssAddress.TREE_HEIGHT_OFFSET);
			Pack.IntToBigEndian(hashTreeIndex, hashTreeAddress, XmssAddress.TREE_INDEX_OFFSET);
			while (!stack.IsEmpty() && stack.Peek().GetHeight() == node.GetHeight()) {
				/* add to authenticationPath if leafIndex == 1 */
				int indexOnHeight = indexLeaf / (1 << node.GetHeight());
				if (indexOnHeight == 1) {
					authenticationPath.Add(node);
				}
				/* store next right authentication node */
				if (indexOnHeight == 3 && node.GetHeight() < (treeHeight - k)) {
					treeHashInstances.Get(node.GetHeight()).SetNode(node);
				}
				if (indexOnHeight >= 3 && (indexOnHeight & 1) == 1 && node.GetHeight() >= (treeHeight - k) && node.GetHeight() <= (treeHeight - 2)) {
					if (retain.Get(node.GetHeight()) == null) {
						LinkedList<XmssNode> queue = new LinkedList<XmssNode>();
						queue.Add(node);
						retain.Put(node.GetHeight(), queue);
					}
					else {
						retain.Get(node.GetHeight()).Add(node);
					}
				}
				hashTreeIndex = (hashTreeIndex - 1) / 2;
				Pack.IntToBigEndian(hashTreeIndex, hashTreeAddress, XmssAddress.TREE_INDEX_OFFSET);
				node = XmssNodeUtil.RandomizeHash(wotsPlus, stack.Pop(), node, hashTreeAddress, nodeKey, nodeMask);
				node = node.IncrementHeight();
				Pack.IntToBigEndian(++hashTreeHeight, hashTreeAddress, XmssAddress.TREE_HEIGHT_OFFSET);
			}
			/* push to stack */
			stack.Push(node);
		}
		root = stack.Pop();
	}

	/// <summary>Advance this state one leaf (RFC 8391 sec. 4.1.6 algorithm 11).</summary>
	/// <param name="otsAddress">
	/// the 32-byte encoding of the OTS hash address the tree starts at. Read and
	///                   never written, as in <c>initialize</c>: the leaf branch below and the
	///                   tree hash updates that close the method both step a copy of it. Here that
	///                   is the contract rather than a live hazard - nothing reached today reads
	///                   the OTS address word of what it passed afterwards, and dropping the copy
	///                   leaves the compatibility oracle and this package's own tests green - but
	///                   the same starting address is handed in once per leaf a state is walked
	///                   forward over, and the copy is what keeps those calls independent.
	/// </param>
	private void NextAuthenticationPath(byte[] publicSeed, byte[] secretSeed, byte[] otsAddress) {
		if (used) {
			throw new System.InvalidOperationException("index already used");
		}
		if (index > maxIndex - 1) {
			throw new System.InvalidOperationException("index out of bounds");
		}
		/* determine tau */
		int tau = XmssUtil.CalculateTau(index, treeHeight);
		/* parent of leaf on height tau+1 is a left node */
		if (((index >> (tau + 1)) & 1) == 0 && (tau < (treeHeight - 1))) {
			keep.Put(tau, authenticationPath.Get(tau));
		}
		/* prepare addresses - the two below the leaf's name the same tree as it, so they are taken
		 * from its encoding rather than assembled beside it */
		byte[] leafAddress = Arrays.Clone(otsAddress);
		byte[] lTreeAddress = XmssAddress.SubtreeAddressOf(otsAddress, XmssAddress.LTREE_TYPE);
		byte[] hashTreeAddress = XmssAddress.SubtreeAddressOf(otsAddress, XmssAddress.HASH_TREE_TYPE);
		/* and one pair of working buffers for whichever of the two branches below runs; see
		 * XMSSNodeUtil.randomizeHash */
		int n = wotsPlus.GetParams().GetTreeDigestSize();
		byte[] nodeKey = new byte[n];
		byte[] nodeMask = new byte[2 * n];
		/* leaf is a left node */
		if (tau == 0) {
			Pack.IntToBigEndian(index, leafAddress, XmssAddress.OTS_ADDRESS_OFFSET);
			/*
			 * import WOTSPlusSecretKey as its needed to calculate the public
			 * key on the fly
			 */
			wotsPlus.ImportSecretKey(secretSeed, leafAddress, publicSeed);
			WotsPlusPublicKeyParameters wotsPlusPublicKey = wotsPlus.GetPublicKey(leafAddress);
			Pack.IntToBigEndian(index, lTreeAddress, XmssAddress.LTREE_ADDRESS_OFFSET);
			XmssNode node = XmssNodeUtil.LTree(wotsPlus, wotsPlusPublicKey, lTreeAddress, nodeKey, nodeMask);
			authenticationPath.Set(0, node);
		}
		else {
			/* add new left node on height tau to authentication path */
			Pack.IntToBigEndian(tau - 1, hashTreeAddress, XmssAddress.TREE_HEIGHT_OFFSET);
			Pack.IntToBigEndian(index >> tau, hashTreeAddress, XmssAddress.TREE_INDEX_OFFSET);
			// the public seed, and a placeholder where the one-time secret key goes. Nothing on
			// this branch derives a WOTS+ key: randomizeHash below takes getPublicSeed() and
			// getKhf() off this object and reads nothing else, where the leaf branch above imports
			// a real key because it goes on to build a public key out of it. So the PRF this used
			// to run was a hash computed to be thrown away, on the roughly half of all advances
			// that come here - and it was a PRF over an address this branch never named its leaf
			// in, so what it derived was not even the leaf's key. The zero placeholder is the one
			// XMSSEngine imports wherever it needs the seed alone, and it leaves no one-time key
			// material behind in an object that has no use for it.
			wotsPlus.ImportKeys(new byte[n], publicSeed);
			// the node this state kept the last time the path passed height tau - 1. One that
			// reached this index by signing always has it; one that arrived by import need not, and
			// reading through the gap raises a NullPointerException from inside the hash rather than
			// saying what is wrong.
			XmssNode keptNode = keep.Get(tau - 1);
			if (keptNode == null) {
				throw new System.InvalidOperationException("missing keep node in BDS state");
			}
			XmssNode node = XmssNodeUtil.RandomizeHash(wotsPlus, authenticationPath.Get(tau - 1), keptNode, hashTreeAddress, nodeKey, nodeMask);
			node = node.IncrementHeight();
			authenticationPath.Set(tau, node);
			keep.Remove(tau - 1);
			/* add new right nodes to authentication path */
			for (int height = 0; height < tau; height++) {
				if (height < (treeHeight - k)) {
					authenticationPath.Set(height, treeHashInstances.Get(height).GetTailNode());
				}
				else {
					// as for the kept node above: an imported state can be missing the queue for this
					// height, or carry it empty, and either is a corrupt state rather than a
					// NullPointerException or a NoSuchElementException from the queue itself
					List<XmssNode> retained = retain.Get(height);
					if (retained == null || retained.IsEmpty()) {
						throw new System.InvalidOperationException("missing retain node in BDS state");
					}
					authenticationPath.Set(height, retained.Remove(0));
				}
			}
			/* reinitialize treehash instances */
			int minHeight = JavaMath.Min(tau, treeHeight - k);
			for (int height = 0; height < minHeight; height++) {
				int startIndex = index + 1 + (3 * (1 << height));
				if (startIndex < (1 << treeHeight)) {
					treeHashInstances.Get(height).Initialize(startIndex);
				}
			}
		}
		/* update treehash instances */
		for (int i = 0; i < (treeHeight - k) >> 1; i++) {
			BdsTreeHash treeHash = GetBDSTreeHashInstanceForUpdate();
			if (treeHash != null) {
				treeHash.Update(stack, wotsPlus, publicSeed, secretSeed, leafAddress);
			}
		}
		index++;
	}

	internal bool IsUsed() {
		return used;
	}

	internal void MarkUsed() {
		this.used = true;
	}

	private BdsTreeHash GetBDSTreeHashInstanceForUpdate() {
		BdsTreeHash ret = null;
		foreach (BdsTreeHash treeHash in treeHashInstances) {
			if (treeHash.IsFinished() || !treeHash.IsInitialized()) {
				continue;
			}
			if (ret == null) {
				ret = treeHash;
				continue;
			}
			if (treeHash.GetHeight() < ret.GetHeight()) {
				ret = treeHash;
				continue;
			}
			if (treeHash.GetHeight() == ret.GetHeight()) {
				if (treeHash.GetIndexLeaf() < ret.GetIndexLeaf()) {
					ret = treeHash;
				}
			}
		}
		return ret;
	}

	internal void Validate() {
		if (authenticationPath == null) {
			throw new System.InvalidOperationException("authenticationPath == null");
		}
		if (retain == null) {
			throw new System.InvalidOperationException("retain == null");
		}
		if (stack == null) {
			throw new System.InvalidOperationException("stack == null");
		}
		if (treeHashInstances == null) {
			throw new System.InvalidOperationException("treeHashInstances == null");
		}
		if (keep == null) {
			throw new System.InvalidOperationException("keep == null");
		}
		if (treeHeight < 2 || treeHeight > XmssParameters.MAX_HEIGHT) {
			throw new System.InvalidOperationException("treeHeight in BDS state out of bounds");
		}
		if (k > treeHeight || k < 2 || ((treeHeight - k) & 1) != 0) {
			throw new System.InvalidOperationException("k in BDS state out of bounds");
		}
		int maxIndexLimit = (1 << treeHeight) - 1;
		if (maxIndex < 0 || maxIndex > maxIndexLimit || index < 0 || index > maxIndex + 1) {
			throw new System.InvalidOperationException("index in BDS state out of bounds");
		}
		if (root == null) {
			if (!authenticationPath.IsEmpty()) {
				throw new System.InvalidOperationException("authenticationPath present without root");
			}
		}
		else {
			if (root.GetHeight() != treeHeight || authenticationPath.Size() != treeHeight) {
				throw new System.InvalidOperationException("inconsistent root or authenticationPath in BDS state");
			}
		}
		if (treeHashInstances.Size() != treeHeight - k || retain.Size() > k - 1 || stack.Size() > treeHeight || keep.Size() > treeHeight) {
			throw new System.InvalidOperationException("inconsistent collection size in BDS state");
		}
	}

	public void Validate(XmssParameters @params) {
		Validate();
		// how the key was generated as well as the shape: a state built over a tree whose one-time
		// keys were derived, or hashed, the other way has the right heights and sizes throughout,
		// and every authentication path it hands out is for a tree that is not the key's - each
		// signature would fail to verify and spend a one-time key doing so
		if (treeHeight != @params.Height || k != @params.GetK() || sp800208 == @params.HasLegacyKeyDerivation()) {
			throw new System.InvalidOperationException("BDS state does not match XMSS parameters");
		}
		int digestSize = @params.TreeDigestSize;
		ValidateNode(root, digestSize, treeHeight, treeHeight);
		for (int i = 0; i < authenticationPath.Size(); i++) {
			ValidateRequiredNode(authenticationPath.Get(i), digestSize, i, i);
		}
		for (Iterator<int?> it = retain.KeySet().Iterator(); it.HasNext(); ) {
			int height = it.Next().IntValue();
			if (height < treeHeight - k || height > treeHeight - 2) {
				throw new System.InvalidOperationException("retain height in BDS state out of bounds");
			}
			List<XmssNode> nodes = retain.Get(height);
			int maximumRetained = (1 << (treeHeight - height - 1)) - 1;
			if (nodes == null || nodes.Size() > maximumRetained) {
				throw new System.InvalidOperationException("retain queue in BDS state out of bounds");
			}
			ValidateNodes(nodes, digestSize, height, height);
		}
		ValidateNodes(stack, digestSize, 0, treeHeight);
		for (int i = 0; i < treeHashInstances.Size(); i++) {
			BdsTreeHash treeHash = treeHashInstances.Get(i);
			if (treeHash == null || treeHash.GetInitialHeight() != i || treeHash.GetRawHeight() < 0 || treeHash.GetRawHeight() > i || treeHash.GetIndexLeaf() < 0 || treeHash.GetIndexLeaf() > (1 << treeHeight) - 1) {
				throw new System.InvalidOperationException("tree hash in BDS state out of bounds");
			}
			ValidateNode(treeHash.GetTailNode(), digestSize, 0, i);
		}
		for (Iterator<int?> it = keep.KeySet().Iterator(); it.HasNext(); ) {
			int height = it.Next().IntValue();
			if (height < 0 || height > treeHeight - 2) {
				throw new System.InvalidOperationException("keep height in BDS state out of bounds");
			}
			ValidateRequiredNode(keep.Get(height), digestSize, height, height);
		}
	}

	/// <summary>
	/// Confirm the root this state carries is the one the enclosing private key declares. The two are
	/// independent copies of the same value in one encoding and always agree on a genuine key, so a
	/// disagreement means the stored key has been corrupted. Left unchecked, a corrupted root is
	/// accepted and then poisons every signature the key makes - the root is hashed into the message
	/// digest, so the signature simply does not verify, with nothing to say why (github #2414).
	/// </summary>
	/// <param name="expectedRoot">the root the private key declares.</param>
	/// <remarks>
	/// A null root on either side is not compared: BDS.validate tolerates an absent root node, and a
	/// key built without one carries zeros.
	/// </remarks>
	public void ValidateRoot(byte[] expectedRoot) {
		if (root == null || expectedRoot == null) {
			return;
		}
		if (!Arrays.AreEqual(root.GetValue(), expectedRoot)) {
			throw new System.InvalidOperationException("BDS state root does not match the private key root");
		}
	}

	public void Validate(XmssParameters @params, int expectedIndex) {
		Validate(@params);
		// RFC 8391 Section 1.1 requires each secret-key state to be used only once. Tie restored BDS
		// state to the enclosing private-key index so stale or mismatched traversal state is rejected.
		if (index != expectedIndex) {
			throw new System.InvalidOperationException("BDS state has wrong index");
		}
	}

	private static void ValidateNodes(Iterable<XmssNode> nodes, int digestSize, int minimumHeight, int maximumHeight) {
		for (Iterator<XmssNode> it = nodes.Iterator(); it.HasNext(); ) {
			ValidateRequiredNode(it.Next(), digestSize, minimumHeight, maximumHeight);
		}
	}

	private static void ValidateRequiredNode(XmssNode node, int digestSize, int minimumHeight, int maximumHeight) {
		if (node == null) {
			throw new System.InvalidOperationException("null XMSS node in BDS state");
		}
		ValidateNode(node, digestSize, minimumHeight, maximumHeight);
	}

	private static void ValidateNode(XmssNode node, int digestSize, int minimumHeight, int maximumHeight) {
		if (node != null) {
			if (node.GetHeight() < minimumHeight || node.GetHeight() > maximumHeight || !node.HasValueLength(digestSize)) {
				throw new System.InvalidOperationException("XMSS node in BDS state out of bounds");
			}
		}
	}

	internal int GetTreeHeight() {
		return treeHeight;
	}

	internal XmssNode GetRoot() {
		return root;
	}

	/// <summary>
	/// The authentication path, as a copy: the one accessor here that still makes one, because
	/// what XMSSEngine does with it is put it in a signature that outlives the call. The five
	/// below hand out the state's own collections, and say there why that is enough for the one
	/// caller they have.
	/// </summary>
	internal List<XmssNode> GetAuthenticationPath() {
		List<XmssNode> authenticationPath = new ArrayList<XmssNode>();
		authenticationPath.AddAll(this.authenticationPath);
		return authenticationPath;
	}

	/// <summary>
	/// Whether this state has an authentication path yet, which is what says whether the key
	/// holding it can sign: a key decoded from an encoding that carried no traversal state has
	/// none. The XMSS^MT side asks the same question of a whole BDSStateMap, which answers it with
	/// its own isEmpty().
	/// </summary>
	/// <remarks>
	/// Here rather than <c>getAuthenticationPath().isEmpty()</c> at the call sites, which built a
	/// copy of the path in order to ask its size - once per signature and once per
	/// hasTraversalState(). Handing out no path, this needs none of the copying that accessor
	/// exists for, so it is a predicate rather than a second way to reach the list.
	/// </remarks>
	internal bool IsAuthenticationPathEmpty() {
		return authenticationPath.IsEmpty();
	}

	public int Index {
		get {
			return index;
		}
	}

	public int MaxIndex {
		get {
			return maxIndex;
		}
	}

	internal int GetK() {
		return k;
	}

	internal bool IsLegacy() {
		return !sp800208;
	}

	/*
	 * The state's own five collections, by reference rather than as a copy of each.
	 * BDSStateCodec.writeBDS is the caller - it asks each one its size and iterates it, writing
	 * every one of them to a stream and none of them to itself, the terms XMSSReducedSignature
	 * hands out its WOTS+ blocks on.
	 *
	 * What a copy would guard against is a caller that writes, not the state writing to itself.
	 * These five are filled inside constructors and never after: advancing means building the
	 * successor (getNextState, and BDSStateMap.getNextState over it), and initialize() and
	 * nextAuthenticationPath() are both private and reached only from a constructor, over
	 * collections it has already copied. The one thing a published state does change in place is
	 * its used mark, which markUsed() sets and writeBDS reads through isUsed() rather than through
	 * any of these.
	 *
	 * So a reader that writes nothing has nothing to be protected from, and the copies these
	 * replace cost an h = 10 SHA-256 XMSS key 896 of the 5664 bytes it allocated per getEncoded(),
	 * and an h = 20 d = 2 XMSS^MT key 857 of 5825 - most of it the eight tree hash instances
	 * cloneTreeHashInstances() walks, at 368 bytes, and the 184 a stack and a keep map that are
	 * both empty at index 0 were costing to copy.
	 *
	 * getAuthenticationPath() above is the copying accessor that stays, because the path it hands
	 * XMSSEngine goes into a signature that outlives the call, where these are read and dropped
	 * inside writeBDS. The other four had no caller left but the tests and are gone; anything that
	 * needs one of them to hold still wants the copy BDS(BDS) makes rather than one of its own,
	 * because the depth is not obvious - cloneRetain() reaches the queues nextAuthenticationPath()
	 * calls remove(0) on, and cloneTreeHashInstances() each instance it updates, where copying the
	 * map or the list alone would leave both shared. The field by field constructor is not that
	 * copy: it adopts what it is handed, for the decoder that built it.
	 */
	internal List<XmssNode> GetLiveAuthenticationPath() {
		return authenticationPath;
	}

	internal Map<int?, List<XmssNode>> GetLiveRetain() {
		return retain;
	}

	internal Stack<XmssNode> GetLiveStack() {
		return stack;
	}

	internal List<BdsTreeHash> GetLiveTreeHashInstances() {
		return treeHashInstances;
	}

	internal Map<int?, XmssNode> GetLiveKeep() {
		return keep;
	}

	public Bds WithWOTSDigest(DerObjectIdentifier digestName) {
		return new Bds(this, digestName, -1);
	}

	public Bds WithWOTSDigest(DerObjectIdentifier digestName, int digestSize) {
		return new Bds(this, digestName, digestSize);
	}

	public Bds WithMaxIndex(int maxIndex, DerObjectIdentifier digestName) {
		return new Bds(this, maxIndex, digestName, -1);
	}

	public Bds WithMaxIndex(int maxIndex, DerObjectIdentifier digestName, int digestSize) {
		return new Bds(this, maxIndex, digestName, digestSize);
	}
}
