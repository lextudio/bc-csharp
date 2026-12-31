namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using XmssParameters = Org.BouncyCastle.Crypto.Parameters.XmssParameters;

/// <summary>
/// Codec for the implementation-specific BDS traversal state stored with an XMSS or XMSSMT private key.
/// </summary>
/// <remarks>
/// RFC 8391 Sections 4.1.7 and 4.2.2 leave the private-key representation unspecified, and Section 4.1.9
/// refers to BDS [BDS09] only as one of the authentication-path computation optimizations. Consequently,
/// this versioned encoding is a BC private-key implementation detail, not an RFC-defined interchange format.
/// </remarks>
internal sealed partial class BdsStateCodec {
	public const int BDS_STATE_MAGIC = 0x42445300;

	public const int BDS_STATE_MAP_MAGIC = 0x42444d00;

	/// <summary>
	/// The version the state of a key BC 1.87 and earlier generated is written in, and the only one those
	/// releases write: the layout is the same in both versions, and the version says how the key the
	/// state belongs to was generated.
	/// </summary>
	private const int STATE_VERSION = 1;

	/// <summary>
	/// The version of the state of every key generated since: its WOTS+ private keys derived with
	/// PRFkeygen as SP 800-208 sec. 6.2 specifies and, at n = 24, its keyed hash functions prefixed
	/// with the toByte(x, 4) of SP 800-208 sec. 5.2 and 5.4. A key whose state is version 1, or the
	/// Java serialized form of earlier releases, goes on deriving and hashing the way those releases
	/// did; see <see cref="XmssEngine.IsLegacy"/>. A release that knows only version 1 refuses this
	/// one as unsupported rather than signing with one-time keys the key's tree was not built from.
	/// </summary>
	private const int SP800208_STATE_VERSION = 2;

	private const int MAX_ENCODED_STATE_SIZE = 4 * 1024 * 1024;

	private const int MAX_DIGEST_SIZE = 64;

	private const int MAX_STATE_MAP_ENTRIES = 64;

	private const int MAX_NODES = 4096;

	private const int CHECKSUM_SIZE = 32;

	/// <summary>
	/// The bytes withChecksum() reserves at the end of the stream before copying the encoding out of
	/// it, overwritten with the checksum itself the moment it has. Only ever read from, so sharing it
	/// says nothing about threads.
	/// </summary>
	private static readonly byte[] CHECKSUM_PLACEHOLDER = new byte[CHECKSUM_SIZE];

	private BdsStateCodec() {
	}

	public static bool IsBDSStateEncoding(byte[] encoding) {
		return HasMagic(encoding, BDS_STATE_MAGIC);
	}

	public static bool IsBDSStateMapEncoding(byte[] encoding) {
		return HasMagic(encoding, BDS_STATE_MAP_MAGIC);
	}

	public static byte[] Encode(Bds state, byte[] publicSeed) {
		ByteArrayOutputStream byteOut = new ByteArrayOutputStream();
		DataOutputStream dataOut = new DataOutputStream(byteOut);
		dataOut.WriteInt(BDS_STATE_MAGIC);
		dataOut.WriteInt(StateVersion(!state.IsLegacy()));
		WriteBDS(dataOut, state, !state.IsLegacy());
		dataOut.Flush();
		return CheckedEncoding(WithChecksum(byteOut, publicSeed));
	}

	public static byte[] Encode(BdsStateMap stateMap, byte[] publicSeed) {
		ByteArrayOutputStream byteOut = new ByteArrayOutputStream();
		DataOutputStream dataOut = new DataOutputStream(byteOut);
		bool sp800208 = !stateMap.IsLegacy();
		dataOut.WriteInt(BDS_STATE_MAP_MAGIC);
		dataOut.WriteInt(StateVersion(sp800208));
		dataOut.WriteLong(stateMap.MaxIndex);
		Map<int?, Bds> states = stateMap.GetStateMap();
		if (states.Size() > MAX_STATE_MAP_ENTRIES) {
			throw new System.IO.IOException("too many BDS states");
		}
		dataOut.WriteInt(states.Size());
		for (Iterator<int?> it = states.KeySet().Iterator(); it.HasNext(); ) {
			int? layer = it.Next();
			dataOut.WriteInt(layer.IntValue());
			WriteBDS(dataOut, states.Get(layer), sp800208);
		}
		dataOut.Flush();
		return CheckedEncoding(WithChecksum(byteOut, publicSeed));
	}

	public static Bds DecodeBDS(byte[] encoding, byte[] publicSeed) {
		CheckEncodingSize(encoding);
		DataInputStream dataIn = new DataInputStream(new ByteArrayInputStream(encoding, 0, CheckedBodyLength(encoding, publicSeed)));
		bool sp800208 = ReadHeader(dataIn, BDS_STATE_MAGIC);
		Bds state = ReadBDS(dataIn, new BdsStateCodec.NodeBudget(), sp800208);
		CheckFinished(dataIn);
		return state;
	}

	public static BdsStateMap DecodeBDSStateMap(byte[] encoding, byte[] publicSeed) {
		CheckEncodingSize(encoding);
		DataInputStream dataIn = new DataInputStream(new ByteArrayInputStream(encoding, 0, CheckedBodyLength(encoding, publicSeed)));
		bool sp800208 = ReadHeader(dataIn, BDS_STATE_MAP_MAGIC);
		long maxIndex = dataIn.ReadLong();
		if (maxIndex < 0) {
			throw new System.IO.IOException("negative BDS state map maxIndex");
		}
		int stateCount = ReadCount(dataIn, MAX_STATE_MAP_ENTRIES, "BDS state map");
		BdsStateMap stateMap = new BdsStateMap(maxIndex, sp800208);
		BdsStateCodec.NodeBudget nodeBudget = new BdsStateCodec.NodeBudget();
		int previousLayer = -1;
		for (int i = 0; i < stateCount; i++) {
			int layer = dataIn.ReadInt();
			if (layer <= previousLayer) {
				throw new System.IO.IOException("invalid BDS state map layer");
			}
			stateMap.Put(layer, ReadBDS(dataIn, nodeBudget, sp800208));
			previousLayer = layer;
		}
		CheckFinished(dataIn);
		return stateMap;
	}

	/// <param name="sp800208">
	/// what the header written ahead of the state says of its key, which a layer of
	///                 a state map has to agree with: the version is the map's, and the layers are
	///                 read back under it.
	/// </param>
	private static void WriteBDS(DataOutputStream dataOut, Bds state, bool sp800208) {
		try {
			state.Validate();
		}
		catch (System.InvalidOperationException e) {
			throw InvalidState(e);
		}
		if (state.IsLegacy() == sp800208) {
			throw new System.IO.IOException("inconsistent version in BDS state");
		}
		int treeHeight = state.GetTreeHeight();
		dataOut.WriteInt(treeHeight);
		dataOut.WriteInt(state.GetK());
		dataOut.WriteInt(state.MaxIndex);
		dataOut.WriteInt(state.Index);
		WriteBoolean(dataOut, state.IsUsed());
		WriteOptionalNode(dataOut, state.GetRoot(), treeHeight);
		List<XmssNode> authenticationPath = state.GetLiveAuthenticationPath();
		dataOut.WriteInt(authenticationPath.Size());
		for (int i = 0; i < authenticationPath.Size(); i++) {
			WriteNode(dataOut, authenticationPath.Get(i), treeHeight);
		}
		Map<int?, List<XmssNode>> retain = state.GetLiveRetain();
		dataOut.WriteInt(retain.Size());
		for (Iterator<int?> it = retain.KeySet().Iterator(); it.HasNext(); ) {
			int? height = it.Next();
			List<XmssNode> nodes = retain.Get(height);
			dataOut.WriteInt(height.IntValue());
			dataOut.WriteInt(nodes.Size());
			WriteNodes(dataOut, nodes, treeHeight);
		}
		Stack<XmssNode> stack = state.GetLiveStack();
		dataOut.WriteInt(stack.Size());
		WriteNodes(dataOut, stack, treeHeight);
		List<BdsTreeHash> treeHashes = state.GetLiveTreeHashInstances();
		dataOut.WriteInt(treeHashes.Size());
		for (Iterator<BdsTreeHash> it = treeHashes.Iterator(); it.HasNext(); ) {
			BdsTreeHash treeHash = it.Next();
			dataOut.WriteInt(treeHash.GetInitialHeight());
			dataOut.WriteInt(treeHash.GetRawHeight());
			dataOut.WriteInt(treeHash.GetIndexLeaf());
			WriteBoolean(dataOut, treeHash.IsInitialized());
			WriteBoolean(dataOut, treeHash.IsFinished());
			WriteOptionalNode(dataOut, treeHash.GetTailNode(), treeHeight);
		}
		Map<int?, XmssNode> keep = state.GetLiveKeep();
		dataOut.WriteInt(keep.Size());
		for (Iterator<int?> it = keep.KeySet().Iterator(); it.HasNext(); ) {
			int? height = it.Next();
			dataOut.WriteInt(height.IntValue());
			WriteNode(dataOut, keep.Get(height), treeHeight);
		}
	}

	private static Bds ReadBDS(DataInputStream dataIn, BdsStateCodec.NodeBudget nodeBudget, bool sp800208) {
		int treeHeight = dataIn.ReadInt();
		int k = dataIn.ReadInt();
		int maxIndex = dataIn.ReadInt();
		int index = dataIn.ReadInt();
		bool used = ReadBoolean(dataIn);
		if (treeHeight < 2 || treeHeight > XmssParameters.MAX_HEIGHT) {
			throw new System.IO.IOException("BDS tree height out of bounds");
		}
		// k controls the BDS time-memory trade-off; it is not an XMSS wire parameter. The BDS traversal
		// layout requires 2 <= k <= treeHeight and an even treeHeight - k.
		if (k < 2 || k > treeHeight || ((treeHeight - k) & 1) != 0) {
			throw new System.IO.IOException("BDS k out of bounds");
		}
		int maxIndexLimit = (1 << treeHeight) - 1;
		if (maxIndex < 0 || maxIndex > maxIndexLimit || index < 0 || index > maxIndex + 1) {
			throw new System.IO.IOException("BDS index out of bounds");
		}
		XmssNode root = ReadOptionalNode(dataIn, treeHeight, nodeBudget);
		if (root != null && root.GetHeight() != treeHeight) {
			throw new System.IO.IOException("BDS root has wrong height");
		}
		int authenticationPathCount = ReadCount(dataIn, treeHeight, "BDS authentication path");
		if (authenticationPathCount != 0 && authenticationPathCount != treeHeight) {
			throw new System.IO.IOException("BDS authentication path has wrong size");
		}
		List<XmssNode> authenticationPath = new ArrayList<XmssNode>(authenticationPathCount);
		for (int i = 0; i < authenticationPathCount; i++) {
			authenticationPath.Add(ReadNode(dataIn, i, i, nodeBudget));
		}
		if ((root == null) != authenticationPath.IsEmpty()) {
			throw new System.IO.IOException("inconsistent BDS root and authentication path");
		}
		int retainCount = ReadCount(dataIn, k - 1, "BDS retain map");
		Map<int?, List<XmssNode>> retain = new TreeMap<int?, List<XmssNode>>();
		int previousRetainHeight = treeHeight - k - 1;
		for (int i = 0; i < retainCount; i++) {
			int height = dataIn.ReadInt();
			if (height <= previousRetainHeight || height > treeHeight - 2) {
				throw new System.IO.IOException("invalid BDS retain height");
			}
			int maximumRetained = (1 << (treeHeight - height - 1)) - 1;
			int nodeCount = ReadCount(dataIn, JavaMath.Min(maximumRetained, nodeBudget.Remaining()), "BDS retain queue");
			LinkedList<XmssNode> nodes = new LinkedList<XmssNode>();
			for (int j = 0; j < nodeCount; j++) {
				nodes.Add(ReadNode(dataIn, height, height, nodeBudget));
			}
			retain.Put(Integers.ValueOf(height), nodes);
			previousRetainHeight = height;
		}
		int stackCount = ReadCount(dataIn, JavaMath.Min(treeHeight, nodeBudget.Remaining()), "BDS stack");
		Stack<XmssNode> stack = new Stack<XmssNode>();
		for (int i = 0; i < stackCount; i++) {
			stack.Push(ReadNode(dataIn, 0, treeHeight, nodeBudget));
		}
		int expectedTreeHashCount = treeHeight - k;
		int treeHashCount = ReadCount(dataIn, expectedTreeHashCount, "BDS tree hash");
		if (treeHashCount != expectedTreeHashCount) {
			throw new System.IO.IOException("BDS tree hash has wrong size");
		}
		List<BdsTreeHash> treeHashes = new ArrayList<BdsTreeHash>(treeHashCount);
		for (int i = 0; i < treeHashCount; i++) {
			int initialHeight = dataIn.ReadInt();
			int height = dataIn.ReadInt();
			int nextIndex = dataIn.ReadInt();
			bool initialized = ReadBoolean(dataIn);
			bool finished = ReadBoolean(dataIn);
			if (initialHeight != i || height < 0 || height > initialHeight || nextIndex < 0 || nextIndex > maxIndexLimit) {
				throw new System.IO.IOException("invalid BDS tree hash state");
			}
			XmssNode tailNode = ReadOptionalNode(dataIn, treeHeight, nodeBudget);
			if (tailNode != null && tailNode.GetHeight() > initialHeight) {
				throw new System.IO.IOException("BDS tree hash tail has wrong height");
			}
			treeHashes.Add(new BdsTreeHash(initialHeight, height, nextIndex, initialized, finished, tailNode));
		}
		int keepCount = ReadCount(dataIn, JavaMath.Min(treeHeight, nodeBudget.Remaining()), "BDS keep map");
		Map<int?, XmssNode> keep = new TreeMap<int?, XmssNode>();
		int previousKeepHeight = -1;
		for (int i = 0; i < keepCount; i++) {
			int height = dataIn.ReadInt();
			if (height <= previousKeepHeight || height > treeHeight - 2) {
				throw new System.IO.IOException("invalid BDS keep height");
			}
			keep.Put(Integers.ValueOf(height), ReadNode(dataIn, height, height, nodeBudget));
			previousKeepHeight = height;
		}
		try {
			return new Bds(sp800208, treeHeight, k, maxIndex, index, used, root, authenticationPath, retain, stack, treeHashes, keep);
		}
		catch (System.InvalidOperationException e) {
			throw InvalidState(e);
		}
	}

	private static void WriteNodes(DataOutputStream dataOut, Iterable<XmssNode> nodes, int treeHeight) {
		for (Iterator<XmssNode> it = nodes.Iterator(); it.HasNext(); ) {
			WriteNode(dataOut, it.Next(), treeHeight);
		}
	}

	private static void WriteOptionalNode(DataOutputStream dataOut, XmssNode node, int treeHeight) {
		WriteBoolean(dataOut, node != null);
		if (node != null) {
			WriteNode(dataOut, node, treeHeight);
		}
	}

	private static void WriteNode(DataOutputStream dataOut, XmssNode node, int treeHeight) {
		if (node == null) {
			throw new System.IO.IOException("null XMSS node");
		}
		int valueLength = node.GetValueLength();
		if (node.GetHeight() < 0 || node.GetHeight() > treeHeight || valueLength < 1 || valueLength > MAX_DIGEST_SIZE) {
			throw new System.IO.IOException("XMSS node out of bounds");
		}
		dataOut.WriteInt(node.GetHeight());
		dataOut.WriteInt(valueLength);
		node.EncodeTo(dataOut);
	}

	private static XmssNode ReadOptionalNode(DataInputStream dataIn, int treeHeight, BdsStateCodec.NodeBudget nodeBudget) {
		if (!ReadBoolean(dataIn)) {
			return null;
		}
		return ReadNode(dataIn, 0, treeHeight, nodeBudget);
	}

	private static XmssNode ReadNode(DataInputStream dataIn, int minimumHeight, int maximumHeight, BdsStateCodec.NodeBudget nodeBudget) {
		nodeBudget.Consume();
		int height = dataIn.ReadInt();
		int valueSize = dataIn.ReadInt();
		if (height < minimumHeight || height > maximumHeight) {
			throw new System.IO.IOException("XMSS node height out of bounds");
		}
		if (valueSize < 1 || valueSize > MAX_DIGEST_SIZE) {
			throw new System.IO.IOException("XMSS node value size out of bounds");
		}
		nodeBudget.SetDigestSize(valueSize);
		byte[] value = new byte[valueSize];
		dataIn.ReadFully(value);
		return new XmssNode(height, value);
	}

	/// <summary>
	/// The trailing checksum over the encoded state, with the key's public seed hashed in front of it.
	/// </summary>
	/// <param name="publicSeed">the key's public seed, or null to bind nothing.</param>
	/// <remarks>
	/// <para>
	/// This is an error-detecting code, not integrity protection. Anyone able to rewrite the
	/// stored private key can recompute it, so it authenticates nothing; what it catches is accidental
	/// corruption - bit rot, a partial write, a truncated record - of the node values inside the state,
	/// which cannot be checked any other way. A BDS authentication path, stack, retain or keep node does
	/// not have its children stored beside it, so recomputing one means rebuilding a subtree, which is
	/// the work this state exists to avoid. It therefore only establishes that the state is unchanged
	/// since it was written, never that it was right when written.
	/// </para><para>
	/// The public seed is hashed in because the state's own root and index are inside the encoding and so
	/// are already covered: binding the seed as well ties the state to the key it belongs to, so a state
	/// transplanted between two keys of the same parameters fails here even though it is internally
	/// consistent. The seed is a public value, deliberately - hashing the secret seed or the PRF key
	/// instead would make the stored checksum a commitment to secret material for no gain in detection,
	/// and the PRF key does not influence the state at all.
	/// </para><para>
	/// The digest is SHA-256 whatever the parameter set's tree digest is: this is a checksum over an
	/// implementation-detail encoding, not part of any scheme.</para>
	/// </remarks>
	private static void ChecksumTo(byte[] encoding, int length, byte[] publicSeed, byte[] @out, int outOff) {
		IDigest digest = new Sha256Digest(CryptoServicePurpose.Internal);
		if (publicSeed != null) {
			digest.BlockUpdate(publicSeed, 0, publicSeed.Length);
		}
		digest.BlockUpdate(encoding, 0, length);
		digest.DoFinal(@out, outOff);
	}

	/// <summary>The encoding held by <c>byteOut</c>, with its checksum appended.</summary>
	/// <remarks>
	/// The stream's own bytes are the body, so the checksum's room is reserved in the stream before
	/// the one copy that takes the encoding out of it, and the checksum is then written straight into
	/// the tail of that copy. Appending it afterwards with Arrays.concatenate meant a second copy of
	/// the whole body - which for a private key encoding is the bulk of it, and the encode path
	/// copies it once more on the way into the key.
	/// </remarks>
	private static byte[] WithChecksum(ByteArrayOutputStream byteOut, byte[] publicSeed) {
		int bodyLength = byteOut.Size();
		byteOut.Write(CHECKSUM_PLACEHOLDER, 0, CHECKSUM_SIZE);
		byte[] encoding = byteOut.ToByteArray();
		ChecksumTo(encoding, bodyLength, publicSeed, encoding, bodyLength);
		return encoding;
	}

	/// <summary>
	/// Verify the trailing checksum and return the length of the body it covers, so the caller can read
	/// the body in place rather than copying it out.
	/// </summary>
	private static int CheckedBodyLength(byte[] encoding, byte[] publicSeed) {
		if (encoding.Length < CHECKSUM_SIZE + 8) {
			throw new System.IO.IOException("BDS state encoding size out of bounds");
		}
		int bodyLength = encoding.Length - CHECKSUM_SIZE;
		byte[] expected = new byte[CHECKSUM_SIZE];
		ChecksumTo(encoding, bodyLength, publicSeed, expected, 0);
		// an error-detecting checksum over material that is not secret, so a plain comparison is
		// what is wanted here - see the note on checksum()
		if (!Arrays.AreEqual(expected, 0, CHECKSUM_SIZE, encoding, bodyLength, encoding.Length)) {
			throw new System.IO.IOException("BDS state checksum does not match");
		}
		return bodyLength;
	}

	private static int StateVersion(bool sp800208) {
		return sp800208 ? SP800208_STATE_VERSION : STATE_VERSION;
	}

	/// <summary>
	/// Read the magic and the version, answering with whether the version is that of a key generated
	/// the SP 800-208 way.
	/// </summary>
	private static bool ReadHeader(DataInputStream dataIn, int expectedMagic) {
		if (dataIn.ReadInt() != expectedMagic) {
			throw new System.IO.IOException("unexpected BDS state magic");
		}
		int version = dataIn.ReadInt();
		if (version == STATE_VERSION) {
			return false;
		}
		if (version == SP800208_STATE_VERSION) {
			return true;
		}
		throw new System.IO.IOException("unsupported BDS state version");
	}

	private static bool ReadBoolean(DataInputStream dataIn) {
		int value = dataIn.ReadUnsignedByte();
		if (value > 1) {
			throw new System.IO.IOException("invalid boolean in BDS state");
		}
		return value == 1;
	}

	private static void WriteBoolean(DataOutputStream dataOut, bool value) {
		dataOut.WriteByte(value ? 1 : 0);
	}

	private static int ReadCount(DataInputStream dataIn, int maximum, string name) {
		int count = dataIn.ReadInt();
		if (count < 0 || count > maximum) {
			throw new System.IO.IOException(name + " size out of bounds");
		}
		return count;
	}

	private static void CheckFinished(DataInputStream dataIn) {
		if (dataIn.Available() != 0) {
			throw new System.IO.IOException("unexpected data at end of BDS state");
		}
	}

	private static byte[] CheckedEncoding(byte[] encoding) {
		CheckEncodingSize(encoding);
		return encoding;
	}

	public static void CheckEncodingSize(byte[] encoding) {
		if (encoding == null || encoding.Length < 8 || encoding.Length > MAX_ENCODED_STATE_SIZE) {
			throw new System.IO.IOException("BDS state encoding size out of bounds");
		}
	}

	private static bool HasMagic(byte[] encoding, int magic) {
		return encoding != null && encoding.Length >= 4 && Pack.BigEndianToInt(encoding, 0) == magic;
	}

	private static System.IO.IOException InvalidState(System.InvalidOperationException cause) {
		return Exceptions.IoException("invalid BDS state", cause);
	}

	internal sealed partial class NodeBudget {
		internal int remaining = MAX_NODES;

		internal int digestSize;

		internal int Remaining() {
			return remaining;
		}

		internal void Consume() {
			if (remaining == 0) {
				throw new System.IO.IOException("too many XMSS nodes in BDS state");
			}
			remaining--;
		}

		internal void SetDigestSize(int valueSize) {
			if (digestSize == 0) {
				digestSize = valueSize;
			}
			else if (digestSize != valueSize) {
				throw new System.IO.IOException("inconsistent XMSS node value sizes");
			}
		}
	}
}
