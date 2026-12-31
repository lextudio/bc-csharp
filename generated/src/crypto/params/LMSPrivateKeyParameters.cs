namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using ExhaustedPrivateKeyException = Org.BouncyCastle.Pqc.Crypto.ExhaustedPrivateKeyException;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Properties = Org.BouncyCastle.Utilities.Properties;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

public partial class LmsPrivateKeyParameters : LmsKeyParameters, ILmsContextBasedSigner, Destroyable {
	/// <summary>
	/// The number of tree nodes eligible for the cache (nodes 1 .. CACHE_TOP_LIMIT - 1: the top six levels
	/// of the tree), in memory and in the persisted trailer alike. It defines the interchange format's
	/// cache-count limit, shared with bc-csharp.
	/// </summary>
	private const int CACHE_TOP_LIMIT = 64;

	/// <summary>
	/// The default ceiling on SEED, overridden by Properties.LMS_MAX_SEED_LENGTH. SP 800-208 sec. 6.1 makes SEED
	/// n bytes, so anything beyond the parameter set's m is interchange slack and 1KiB is generous.
	/// </summary>
	private const int DEFAULT_MAX_SEED_LENGTH = 1024;

	private readonly byte[] I;

	private readonly global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsParameters lmsParameters;

	private readonly int maxQ;

	private readonly byte[] masterSecret;

	//
	// Two tiers of Merkle tree nodes are kept, neither of them secret: every node is published in some
	// signature or recomputed by every verifier.
	//
	// tCache holds nodes 1 .. tCache.length - 1 (at most 63, about 2 KB), computed on demand and kept for the
	// life of the key. It is the tier the encoding persists, so a decoded key resumes with it. Caching
	// deeper nodes buys nothing that lasts: each leaf is consumed once by its parent, and an unbounded
	// cache of every node reaches 2 GB at h = 25. (The WeakHashMap this replaced keyed the deeper nodes
	// on objects nothing retained, so they were collectable on insertion and cost their allocation for
	// a hit rate that depended on when the collector next ran.)
	//
	// retained holds the authentication path of the last one-time key signed with, together with the
	// chain of its ancestors, and is advanced under the key's lock as q is allocated
	// (advanceRetainedPath). Consecutive signatures share most of their path, so a signature costs about
	// (h - 5) / 2 + 1 leaf derivations amortised, in place of the 2^(h - 5) it takes to rebuild the path
	// below the cached top every time. The worst case (crossing into the other half of the tree) is
	// still that rebuild; only a scheduled traversal (BDS) would smooth it. A tree built for the public
	// key is built in path form (getPublicKey), so a freshly generated key already holds the path of
	// its first signature; a decoded key holds none until it signs.
	//
	// The arrays of both tiers are handed out by reference to contexts and signatures and must never be
	// modified or wiped.
	//
	private readonly byte[][] tCache;

	private LmsPrivateKeyParameters.RetainedPath retained;

	/// <summary>
	/// The authentication path of one-time key q with the ancestors of its leaf, indexed by level from
	/// the leaf (0) up to just below the root (h - 1). Immutable: a key replaces it wholesale under its
	/// lock, and a shard or repositioned key inherits the parent's current instance by reference.
	/// </summary>
	internal sealed partial class RetainedPath {
		internal readonly int q;

		internal readonly byte[][] path;

		// path[i] is the sibling of anc[i]
		internal readonly byte[][] anc;

		// anc[0] is the leaf node of q itself
		internal RetainedPath(int q, byte[][] path, byte[][] anc) {
			this.q = q;
			this.path = path;
			this.anc = anc;
		}
	}

	private int q;

	private volatile bool destroyed;

	//
	// These are not final because they can be generated.
	// They also do not need to be persisted.
	//
	private volatile LmsPublicKeyParameters publicKey;

	/// <summary>
	/// A fresh LMS private key (RFC 8554 sec. 5.2, Algorithm 5): the SEED (m bytes) and then the identifier I
	/// (16 bytes) are drawn from the random, in that order, and the key starts at q = 0 with all 2^h one-time
	/// keys available.
	/// </summary>
	public static LmsPrivateKeyParameters Generate(global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsParameters lmsParameters, SecureRandom random) {
		if (lmsParameters == null) {
			throw new System.ArgumentNullException(null, "lmsParameters cannot be null");
		}
		LMSigParameters sigParameters = lmsParameters.LMSigParam;
		byte[] masterSecret = new byte[sigParameters.M];
		random.NextBytes(masterSecret);
		byte[] I = new byte[16];
		random.NextBytes(I);
		return new LmsPrivateKeyParameters(lmsParameters, 0, I, 1 << sigParameters.H, masterSecret);
	}

	/// <summary>
	/// The stand-in an HSS hierarchy holds for a level below the root while a fresh key is built: it carries
	/// the level's parameter set and size so that resetKeyToIndex can replace it, and refuses to act as a key.
	/// </summary>
	internal static LmsPrivateKeyParameters CreatePlaceholder(global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsParameters lmsParameters, int maxQ) {
		return new LmsPrivateKeyParameters(lmsParameters, maxQ);
	}

	/// <summary>
	/// The node cache for a tree of the given height: room for nodes 1 .. length - 1, where length is
	/// the whole tree (2^(h + 1) nodes) or CACHE_TOP_LIMIT, whichever is smaller.
	/// </summary>
	private static byte[][] CreateCache(LMSigParameters sigParameters) {
		int length = JavaMath.Min(CACHE_TOP_LIMIT, 1 << (sigParameters.H + 1));
		return new byte[length][];
	}

	/// <summary>
	/// An LMS private key positioned at one-time key q of the tree named by I (RFC 8554 sec. 5.2, Algorithm 5).
	/// The identifier and master secret are copied, so the caller keeps its arrays.
	/// </summary>
	public LmsPrivateKeyParameters(LMSigParameters sigParameters, LMOtsParameters otsParameters, int q, byte[] I, int maxQ, byte[] masterSecret) : this(global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsParameters.Create(sigParameters, otsParameters), q, Arrays.Clone(I), maxQ, Arrays.Clone(masterSecret)) {
	}

	/// <summary>
	/// An LMS private key positioned at one-time key q of the tree named by I (RFC 8554 sec. 5.2, Algorithm 5).
	/// </summary>
	/// <remarks>
	/// Takes ownership of I and masterSecret: they become the key's own arrays, so a caller must pass arrays it
	/// neither retains nor reuses. The public constructors clone or draw on the caller's behalf; the callers here
	/// pass bytes freshly decoded or derived from a parent key.
	/// </remarks>
	internal LmsPrivateKeyParameters(global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsParameters lmsParameters, int q, byte[] I, int maxQ, byte[] masterSecret) : base(true) {
		LMSigParameters sigParameters = lmsParameters.LMSigParam;
		// the checks the decoder applies, so a key built directly is not one it would refuse
		if (I == null || I.Length != 16) {
			throw new System.ArgumentException("LMS key identifier I must be 16 bytes");
		}
		if (masterSecret == null || masterSecret.Length < sigParameters.M) {
			throw new System.ArgumentException("master secret length is less than " + sigParameters.M);
		}
		int twoToH = 1 << sigParameters.H;
		if (q < 0 || maxQ < 0 || maxQ > twoToH || q > maxQ) {
			throw new System.ArgumentException("LMS private key q/maxQ out of range: q=" + q + " maxQ=" + maxQ + " 2^h=" + twoToH);
		}
		this.lmsParameters = lmsParameters;
		this.q = q;
		this.I = I;
		this.maxQ = maxQ;
		this.masterSecret = masterSecret;
		this.tCache = CreateCache(sigParameters);
	}

	/// <summary>
	/// A key with no position, identifier or seed of its own - the placeholder an HSS hierarchy is
	/// built with for the levels below the root, each of which resetKeyToIndex replaces from the
	/// level above before the key is used. The sentinel values are deliberately ones the public
	/// constructor refuses, so a placeholder can never be mistaken for a key that was merely built
	/// carelessly, and the key itself refuses to sign, publish, encode or derive from itself.
	/// </summary>
	/// <remarks>Deprecated. This class is not intended to be subclassed; the constructor will be removed.</remarks>
	protected LmsPrivateKeyParameters(LMSigParameters sigParameters, LMOtsParameters otsParameters, int maxQ) : this(global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsParameters.Create(sigParameters, otsParameters), maxQ) {
	}

	/// <summary>The placeholder constructor above, taking the parameter sets already bundled.</summary>
	private LmsPrivateKeyParameters(global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsParameters lmsParameters, int maxQ) : base(true) {
		this.lmsParameters = lmsParameters;
		this.q = -1;
		this.I = new byte[0];
		this.maxQ = maxQ;
		this.masterSecret = new byte[0];
		// No tree to cache: resetKeyToIndex replaces a placeholder before anything reaches its nodes. The
		// absent cache is also what marks the key as a placeholder (checkNotPlaceholder), so one that leaked
		// past the reset fails at its first use rather than encoding a bogus key.
		this.tCache = null;
	}

	// Called under the parent's lock (extractKeyShard, repositionTo), which is what makes reading its
	// retained path and destroyed flag safe. I, masterSecret and tCache are shared by reference with the
	// parent; the retained path too, but it is immutable and holds no secrets.
	private LmsPrivateKeyParameters(LmsPrivateKeyParameters parent, int q, int maxQ) : base(true) {
		this.lmsParameters = parent.lmsParameters;
		this.q = q;
		this.I = parent.I;
		this.maxQ = maxQ;
		this.masterSecret = parent.masterSecret;
		// the flag travels with the array it describes: a copy of a destroyed key must not present the
		// zeroed seed as a live one
		this.destroyed = parent.destroyed;
		this.tCache = parent.tCache;
		this.retained = parent.retained;
		this.publicKey = parent.publicKey;
	}

	/// <summary>
	/// This key's tree at a different one-time key. A Merkle tree is a function of the key
	/// identifier, the master secret and the parameter sets and not of q, so a key repositioned
	/// within its own tree has exactly the nodes this one has: it shares the node cache and the
	/// public key rather than rebuilding a tree that has already been built. HSS repositioning uses
	/// this in place of regenerating a component key whose identifier and seed have not changed,
	/// which otherwise costs about as much as key generation (github #2414).
	/// </summary>
	/// <param name="q">the one-time key to position at.</param>
	/// <remarks>
	/// The result is what regeneration produced in every respect but the work done to get it - the
	/// tree's full range of one-time keys, and the same cache bound - so it encodes identically.
	/// </remarks>
	internal virtual LmsPrivateKeyParameters RepositionTo(int q) {
		lock (this) {
			int twoToH = 1 << lmsParameters.LMSigParam.H;
			if (q < 0 || q > twoToH) {
				throw new System.ArgumentException("LMS private key q out of range: q=" + q + " 2^h=" + twoToH);
			}
			return new LmsPrivateKeyParameters(this, q, twoToH);
		}
	}

	public static LmsPrivateKeyParameters GetInstance(byte[] privEnc, byte[] pubEnc) {
		LmsPrivateKeyParameters pKey = GetInstance(privEnc);
		LmsPublicKeyParameters pubKey = LmsPublicKeyParameters.GetInstance(pubEnc);
		// cross-check rather than adopt, as the HSS twin does; the root only where it is cached
		if (!Arrays.AreEqual(pKey.GetI(), pubKey.GetI()) || pKey.SigParameters.GetType() != pubKey.SigParameters.GetType() || pKey.OtsParameters.GetType() != pubKey.OtsParameters.GetType()) {
			throw new System.IO.IOException("LMS public key does not match the private key");
		}
		byte[] cachedRoot = pKey.PeekRootT();
		if (cachedRoot != null && !Arrays.AreEqual(cachedRoot, pubKey.GetT1())) {
			throw new System.IO.IOException("LMS private key tree cache does not match the public key");
		}
		pKey.publicKey = pubKey;
		return pKey;
	}

	public static LmsPrivateKeyParameters GetInstance(object src) {
		if (src is LmsPrivateKeyParameters) {
			return (LmsPrivateKeyParameters)src;
		}
		else if (src is System.IO.Stream and not InputStream) {
			return GetInstance(Streams.ReadAll(InputStream.From((System.IO.Stream)src)));
		}
		else if (src is DataInputStream) {
			DataInputStream dIn = (DataInputStream)src;
			LmsPrivateKeyParameters key = ReadCoreKey(dIn, GetMaxSeedLength());
			//
			// Anything after the master secret is a cache of the top of the Merkle tree (see
			// getEncoded). Priming it here means the first signature made after the key is decoded
			// does not have to rebuild the whole tree, which otherwise costs about as much as key
			// generation. For a standalone key the cache is optional trailing data rather than a
			// new version so that releases predating it still read the key - they stop at the
			// master secret and ignore what follows - at the cost of it being absent rather than
			// malformed when a stream supplies no more bytes. Component keys inside an HSS private
			// key share their stream with the keys and signatures that follow, so "more data"
			// means nothing there - they are read via readKey, where the enclosing HSS encoding's
			// version dictates whether the cache field is present (github #2365).
			//
			if (dIn.Available() > 0) {
				ReadTreeCache(dIn, key);
			}
			return key;
		}
		else if (src is byte[]) {
			InputStream @in = null;
			try {
				@in = new DataInputStream(new ByteArrayInputStream((byte[])src));
				return GetInstance(@in);
			}
			finally {
				if (@in != null) {
					@in.Close();
				}
			}
		}
		else if (src is InputStream) {
			return GetInstance(Streams.ReadAll((InputStream)src));
		}
		throw new System.ArgumentException("cannot parse " + src);
	}

	/// <summary>
	/// Read a component key from a stream shared with the other keys and signatures of an HSS
	/// private key. Unlike the public getInstance entry point, whether the tree-cache field is
	/// present is dictated by the caller - from the enclosing HSS encoding's version - rather
	/// than inferred from the stream having more data, which is meaningless mid-stream.
	/// </summary>
	internal static LmsPrivateKeyParameters ReadComponentKey(DataInputStream dIn, int maxSeedLength, bool withCache) {
		LmsPrivateKeyParameters key = ReadCoreKey(dIn, maxSeedLength);
		if (withCache) {
			ReadTreeCache(dIn, key);
		}
		return key;
	}

	private static LmsPrivateKeyParameters ReadCoreKey(DataInputStream dIn, int maxSeedLength) {
		/*
		.u32str(0) // version
		.u32str(lmsParameters.getLMSigParam().getType()) // type
		.u32str(lmsParameters.getLMOTSParam().getType()) // ots type
		.bytes(I) // I at 16 bytes
		.u32str(q) // q
		.u32str(maxQ) // maximum q
		.u32str(masterSecret.length) // length of master secret.
		.bytes(masterSecret) // the master secret
		.build();
		 */
		if (dIn.ReadInt() != 0) {
			throw new System.IO.IOException("expected version 0 lms private key");
		}
		int sigType = dIn.ReadInt();
		LMSigParameters sigParameters = LMSigParameters.GetParametersForType(sigType);
		if (sigParameters == null) {
			throw new System.IO.IOException("unknown LMS type code: " + sigType);
		}
		int otsType = dIn.ReadInt();
		LMOtsParameters otsParameters = LMOtsParameters.GetParametersForType(otsType);
		if (otsParameters == null) {
			throw new System.IO.IOException("unknown LM-OTS type code: " + otsType);
		}
		byte[] I = new byte[16];
		dIn.ReadFully(I);
		int q = dIn.ReadInt();
		int maxQ = dIn.ReadInt();
		// q selects the LM-OTS leaf and maxQ bounds it, so a stored value outside the tree is not
		// a harmless oddity: the key signs with a one-time key the public key does not commit to,
		// and the signature simply does not verify (github #2414). RFC 8554 sec. 5.3 has
		// 0 <= q < 2^h; maxQ is 2^h for a whole key and lower for a shard (extractKeyShard), and
		// q == maxQ is the legitimate exhausted state.
		int twoToH = 1 << sigParameters.H;
		if (q < 0 || maxQ < 0 || maxQ > twoToH || q > maxQ) {
			throw new System.IO.IOException("LMS private key q/maxQ out of range: q=" + q + " maxQ=" + maxQ + " 2^h=" + twoToH);
		}
		int l = dIn.ReadInt();
		if (l < sigParameters.M) {
			// SP 800-208 sec. 6.1 requires SEED to be n bytes; generateKey has always required m
			throw new System.IO.IOException("master secret length is less than " + sigParameters.M + ": " + l);
		}
		// SP 800-208 sec. 6.1 makes SEED n bytes, so anything beyond m is interchange slack, and the ceiling
		// keeps what is committed on the strength of a length field finite where the stream has no known
		// length for readLenBytesFully to refuse it against. A ceiling below m is ignored: SEED cannot be shorter
		// than m, so it would refuse every key. The limit is the caller's, read once for the whole encoding.
		if (l > JavaMath.Max(sigParameters.M, maxSeedLength)) {
			throw new System.IO.IOException("master secret length exceeds " + maxSeedLength + ": " + l);
		}
		byte[] masterSecret = Streams.ReadLenBytesFully(dIn, l);
		return new LmsPrivateKeyParameters(global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsParameters.Create(sigParameters, otsParameters), q, I, maxQ, masterSecret);
	}

	/// <summary>
	/// The ceiling on SEED length the decoder holds every key in one encoding to: the configured
	/// Properties.LMS_MAX_SEED_LENGTH, or DEFAULT_MAX_SEED_LENGTH when none is set.
	/// </summary>
	/// <remarks>
	/// Read once by the top-level parse of the structure - a standalone key, or an HSS key with its component
	/// keys - and passed down, so the limit cannot shift between the keys of one encoding.
	/// &lt;/remarks&gt;
	/// </remarks>
	internal static int GetMaxSeedLength() {
		return Properties.AsInteger(Properties.LmsMaxSeedLength, DEFAULT_MAX_SEED_LENGTH);
	}

	private static void ReadTreeCache(DataInputStream dIn, LmsPrivateKeyParameters key) {
		int cacheCount = dIn.ReadInt();
		if (cacheCount < 0 || cacheCount >= CACHE_TOP_LIMIT) {
			throw new System.IO.IOException("tree cache node count out of range: " + cacheCount);
		}
		if (cacheCount == 1) {
			throw new System.IO.IOException("tree cache of the root alone cannot be checked for consistency");
		}
		if (cacheCount != 0 && (cacheCount < 3 || ((cacheCount + 1) & cacheCount) != 0)) {
			throw new System.IO.IOException("tree cache node count is not a complete top of tree: " + cacheCount);
		}
		int m = key.SigParameters.M;
		if ((long)cacheCount * m > dIn.Available()) {
			throw new System.IO.IOException("tree cache length exceeded " + dIn.Available());
		}
		byte[][] cachedT = new byte[cacheCount + 1][];
		for (int r = 1; r <= cacheCount; r++) {
			cachedT[r] = new byte[m];
			dIn.ReadFully(cachedT[r]);
		}
		ValidateTreeCache(key, cachedT, cacheCount);
		key.PrimeTreeCache(cachedT);
	}

	/// <summary>
	/// Check the cached nodes are consistent with one another before they are trusted. Every node is
	/// a deterministic function of I, the master secret and the parameters, so a corrupt cache is
	/// detectable without rebuilding the tree: each cached interior node must be the hash of its two
	/// children, and for every node up to cacheCount / 2 both children are themselves cached. A
	/// single altered node therefore always fails its own parent's recomputation - including node 1,
	/// the root, whose children 2 and 3 are cached - so bit rot or a partial write in the stored key
	/// is refused here rather than primed into the tree, where it would change the public key the
	/// key reports or yield a signature that does not verify (github #2414).
	/// </summary>
	/// <remarks>
	/// <para>
	/// That every node is covered holds only because the caller has already refused any node count
	/// that is not a complete top of tree - 2^k - 1 nodes, k at least 2. A node with no cached
	/// sibling pair above it is read but never recomputed: at a count of 1 or 2 that is the root
	/// itself, and at any even count it is the last node, whose parent would need the sibling the
	/// count stops one short of. Every node of a complete top of tree is either recomputed from its
	/// two children or is an input to its own parent's recomputation, so the guarantee above is
	/// exact. This writer emits 63, or 31 for a height-5 shard, so the restriction refuses nothing
	/// it produces.
	/// </para><para>
	/// Only interior nodes are recomputed. A cached node at or beyond 2^h is a leaf, and deriving one
	/// costs an LM-OTS public key - which is the work the cache exists to avoid; a corrupt leaf is
	/// still caught, by its cached parent. The check is (cacheCount - 1) / 2 hashes, independent of h.</para>
	/// </remarks>
	private static void ValidateTreeCache(LmsPrivateKeyParameters key, byte[][] cachedT, int cacheCount) {
		int twoToH = 1 << key.SigParameters.H;
		IDigest H = LmsEngine.CreateDigest(key.SigParameters);
		for (int r = 1; r < twoToH && 2 * r + 1 <= cacheCount; r++) {
			byte[] node = LmsEngine.ComputeNode(H, key.I, r, cachedT[2 * r], cachedT[2 * r + 1]);
			if (!Arrays.AreEqual(node, cachedT[r])) {
				throw new System.IO.IOException("LMS private key tree cache inconsistent at node " + r);
			}
		}
	}

	/// <summary>
	/// Derive the identifier and master seed of the tree below the current one-time key of this
	/// key (RFC 8554 sec. 6.1) - the child an HSS hierarchy hangs off leaf q. The index is not
	/// advanced.
	/// </summary>
	/// <returns>{ I of the child tree, master seed of the child tree }.</returns>
	internal virtual System.Tuple<byte[], byte[]> DeriveChildKey() {
		lock (this) {
			CheckUsable();
			if (q >= maxQ) {
				throw new ExhaustedPrivateKeyException("ots private key exhausted");
			}
			byte[][] child = LmsEngine.DeriveChildKey(lmsParameters.LMOTSParam, I, masterSecret, q);
			return System.Tuple.Create(child[0], child[1]);
		}
	}

	/// <summary>
	/// Derive the identifier and master seed of the tree below one-time key q of this key, which need
	/// not be the current one: HSS repositioning asks for the child at the leaf its index names. The
	/// index is not advanced. The derivation runs under the lock so that the secret is read whole.
	/// </summary>
	/// <returns>{ I of the child tree, master seed of the child tree }.</returns>
	internal virtual System.Tuple<byte[], byte[]> DeriveChildKey(int q) {
		// maxQ rather than 2^h: the two coincide for a whole key, but a leaf beyond a shard's usage limit
		// belongs to some other holder's range, and deriving its child is a misconfiguration to refuse.
		if (q < 0 || q >= maxQ) {
			throw new System.ArgumentException("q out of range");
		}
		lock (this) {
			CheckUsable();
			byte[][] child = LmsEngine.DeriveChildKey(lmsParameters.LMOTSParam, I, masterSecret, q);
			return System.Tuple.Create(child[0], child[1]);
		}
	}

	/// <summary>
	/// Whether this key is the tree with the given identifier and master seed. A Merkle tree is a
	/// function of those and the parameter sets, so two keys agreeing on them are the same tree at
	/// (possibly) different one-time keys.
	/// </summary>
	internal virtual bool HasIdentity(byte[] I, byte[] masterSecret) {
		lock (this) {
			// not checkUsable: resetKeyToIndex asks a placeholder this, and its empty I answers no
			CheckDestroyed();
			return Arrays.AreEqual(this.I, I) && Arrays.ConstantTimeAreEqual(this.masterSecret, masterSecret);
		}
	}

	/// <summary>Return the key index (the q value).</summary>
	/// <value>private key index number.</value>
	public virtual int Index {
		get {
			lock (this) {
				return q;
			}
		}
	}

	internal virtual void IncIndex() {
		lock (this) {
			q++;
		}
	}

	public virtual LmsContext GenerateLmsContext() {
		int q;
		byte[][] path;
		//
		// The index is claimed before the context is handed out, so a one-time key is never issued
		// twice even if the caller then abandons the context. The path is built under the same lock
		// so that the retained path advances in step with the index.
		//
		lock (this) {
			CheckUsable();
			if (this.q >= maxQ) {
				throw new ExhaustedPrivateKeyException("ots private key exhausted");
			}
			q = this.q++;
			path = AdvanceRetainedPath(q);
		}
		return LmsEngine.GenerateSignContext(SigParameters, OtsParameters, I, q, masterSecret, path);
	}

	public virtual byte[] GenerateSignature(LmsContext context) {
		try {
			return LmsEngine.GenerateSign(context).GetEncoded();
		}
		catch (System.IO.IOException e) {
			throw Exceptions.IllegalStateException("unable to encode signature: " + e.Message, e);
		}
	}

	/// <summary>Return a key that can be used usageCount times.</summary>
	/// <param name="usageCount">the number of usages the key should have.</param>
	/// <returns>a key based on the current key that can be used usageCount times.</returns>
	/// <remarks>Note: this will use the range [index...index + usageCount) for the current key.</remarks>
	public virtual LmsPrivateKeyParameters ExtractKeyShard(int usageCount) {
		lock (this) {
			if (usageCount < 0) {
				throw new System.ArgumentException("usageCount cannot be negative");
			}
			if (usageCount > maxQ - q) {
				throw new System.ArgumentException("usageCount exceeds usages remaining");
			}
			int shardIndex = q;
			int shardIndexLimit = q + usageCount;
			// Move this key's index along
			q = shardIndexLimit;
			return new LmsPrivateKeyParameters(this, shardIndex, shardIndexLimit);
		}
	}

	public virtual global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsParameters LmsParameters {
		get {
			return lmsParameters;
		}
	}

	public virtual LMSigParameters SigParameters {
		get {
			return lmsParameters.LMSigParam;
		}
	}

	public virtual LMOtsParameters OtsParameters {
		get {
			return lmsParameters.LMOTSParam;
		}
	}

	public virtual byte[] GetI() {
		return Arrays.Clone(I);
	}

	/// <summary>Return a copy of the master seed of this tree.</summary>
	/// <remarks>
	/// Deprecated. use <see cref="LmsPrivateKeyParameters.GetEncoded"/> instead. A seed handed out alone is a second copy of the
	/// key with no index attached - the state duplication SP 800-208 rules out - whereas the encoding
	/// carries the index, usage limit and tree cache with it.
	/// </remarks>
	public virtual byte[] MasterSecret {
		get {
			byte[] rv = Arrays.Clone(masterSecret);
			// clone first, check second: a destroy() that lands in between has set the flag before
			// it clears the array, so a stale copy is never handed out.
			CheckUsable();
			return rv;
		}
	}

	/// <summary>Destroy this key, zeroizing the master secret it holds.</summary>
	/// <remarks>
	/// The key identifier I, the parameter sets, the index and the cached Merkle tree nodes are
	/// retained - none of them is secret, and the public key stays derivable where the tree's
	/// root is already cached. After destruction <see cref="LmsPrivateKeyParameters.IsDestroyed"/> returns true and
	/// <see cref="LmsPrivateKeyParameters.MasterSecret"/>, <see cref="LmsPrivateKeyParameters.GetEncoded"/>, <see cref="LmsPrivateKeyParameters.GenerateLmsContext"/> and the
	/// derivation of child trees throw <c>IllegalStateException</c>; a signature attempt fails
	/// before its one-time index is claimed. Note: keys repositioned within this tree or split
	/// off it with <see cref="LmsPrivateKeyParameters.ExtractKeyShard"/> share its master secret array, so destroying
	/// this key invalidates them too.
	/// </remarks>
	public virtual void Destroy() {
		lock (this) {
			if (!destroyed) {
				destroyed = true;
				Arrays.Clear(masterSecret);
			}
		}
	}

	public virtual bool IsDestroyed() {
		return destroyed;
	}

	/// <summary>
	/// Refuses a key that cannot act as one: a destroyed key, or the placeholder an HSS hierarchy holds for
	/// a level not yet built (marked by having no node cache).
	/// </summary>
	private void CheckUsable() {
		CheckDestroyed();
		CheckNotPlaceholder();
	}

	private void CheckDestroyed() {
		if (destroyed) {
			throw new System.InvalidOperationException("key destroyed");
		}
	}

	private void CheckNotPlaceholder() {
		if (tCache == null) {
			throw new System.InvalidOperationException("placeholder only");
		}
	}

	public virtual int IndexLimit {
		get {
			return maxQ;
		}
	}

	// TODO Only needs 'int'
	public virtual long UsagesRemaining {
		get {
			return IndexLimit - Index;
		}
	}

	/// <summary>The public key of this tree, derived on first use and kept thereafter.</summary>
	/// <remarks>
	/// Deliberately not taken under the key's monitor: the root node is a function of the identifier,
	/// the master secret and the parameter sets and not of q, so nothing the monitor guards takes part
	/// in deriving it, and holding the monitor for a tree build (up to 2^h leaf derivations) would stall
	/// every one-time key claim on the key for its duration. Concurrent callers race harmlessly -
	/// <c>findT(int)</c> already dedupes the expensive per-node work, so a second caller finds the
	/// tree built - and they publish equal keys.
	/// </remarks>
	public virtual LmsPublicKeyParameters PublicKey {
		get {
			LmsPublicKeyParameters pk = publicKey;
			if (pk == null) {
				// not checkUsable: a destroyed key still publishes its root where it is cached
				CheckNotPlaceholder();
				RetainFirstPath();
				// Tree nodes and I are immutable once published, so the public key shares them rather than copying.
				pk = new LmsPublicKeyParameters(lmsParameters, FindT(1), I);
				publicKey = pk;
			}
			return pk;
		}
	}

	/// <summary>
	/// Build the tree as the authentication path of the current one-time key, when it has to be built
	/// from nothing. It costs exactly the same - every leaf and interior node once - but leaves that
	/// path retained, so the first signature does not rebuild the 2^(h - 5) leaves below the cached top
	/// that the build has just computed and dropped.
	/// </summary>
	/// <remarks>
	/// Unlike the rest of <see cref="LmsPrivateKeyParameters.PublicKey"/> this does take the key's monitor, since the retained
	/// path is the monitor's to advance. It does so only in the case where the first one-time key claim
	/// would take it for the same build anyway, and by the time that claim arrives the path is there
	/// for it: a key with the root cached, or one that has signed, returns here without contending for
	/// anything.
	/// </remarks>
	private void RetainFirstPath() {
		// retained is only ever set, never cleared, so a racy non-null read is a reliable "yes"
		if (retained != null || PeekRootT() != null) {
			return;
		}
		lock (this) {
			if (retained != null || PeekRootT() != null) {
				return;
			}
			// Not an exhausted key, whose q is one past the last leaf and names no path
			if (q < (1 << lmsParameters.LMSigParam.H)) {
				AdvanceRetainedPath(q);
			}
		}
	}

	/// <summary>
	/// Whether an authentication path is currently retained. Used by the regression tests that check
	/// that a key keeps the path produced by building its tree or by signing.
	/// </summary>
	internal virtual bool IsPathRetained() {
		lock (this) {
			return retained != null;
		}
	}

	internal virtual byte[] FindT(int r) {
		if (r >= tCache.Length) {
			return CalcT(r);
		}
		// The lock is held across the (recursive) computation, so a node is computed once and the
		// array it is published in is safely visible to every thread that reads the slot.
		lock (tCache) {
			byte[] t = tCache[r];
			if (t == null) {
				t = CalcT(r);
				tCache[r] = t;
			}
			return t;
		}
	}

	/// <summary>
	/// Build the authentication path of one-time key q, reusing whatever it shares with the path of the
	/// last one-time key signed with, and retain the result in its place. Called under the key's lock.
	/// </summary>
	private byte[][] AdvanceRetainedPath(int q) {
		int h = lmsParameters.LMSigParam.H;
		int r = (1 << h) + q;
		byte[][] path = new byte[h][];
		byte[][] anc = new byte[h][];
		// Levels below 'fresh' need computing; levels from 'fresh' up are shared with the retained path.
		int fresh = h;
		LmsPrivateKeyParameters.RetainedPath old = retained;
		if (old != null) {
			// The paths of q and old.q agree above the highest bit in which the two differ. At that level
			// the roles swap: the old ancestor (root of the subtree just left) becomes the new sibling,
			// and the old sibling (root of the subtree now entered) becomes the new ancestor.
			int b = Integers.BitLength(q ^ old.q);
			if (b == 0) {
				return old.path;
			}
			for (int i = b; i < h; ++i) {
				path[i] = old.path[i];
				anc[i] = old.anc[i];
			}
			path[b - 1] = old.anc[b - 1];
			anc[b - 1] = old.path[b - 1];
			fresh = b - 1;
		}
		// Below the divergence everything lies inside the subtree just entered: the siblings are subtrees
		// that findT computes (caching only those within the pinned top), and the ancestors fold up from
		// the new leaf.
		for (int i = 0; i < fresh; ++i) {
			path[i] = FindT((r >> i) ^ 1);
		}
		if (fresh > 0) {
			anc[0] = FindT(r);
			IDigest tDigest = LmsEngine.CreateDigest(lmsParameters.LMSigParam);
			for (int i = 1; i < fresh; ++i) {
				byte[] child = anc[i - 1];
				byte[] sibling = path[i - 1];
				anc[i] = ((r >> (i - 1)) & 1) == 0 ? LmsEngine.ComputeNode(tDigest, I, r >> i, child, sibling) : LmsEngine.ComputeNode(tDigest, I, r >> i, sibling, child);
			}
			//
			// The fresh ancestors that fall within the pinned top are nodes the cache would otherwise
			// compute again, so they are published now; the siblings already were, by findT. Built
			// from nothing (fresh == h) this is the whole tree in path form, and the root is then one
			// hash away - storing it is what lets getPublicKey come here in place of a plain build.
			//
			lock (tCache) {
				for (int i = 0; i < fresh; ++i) {
					int node = r >> i;
					if (node < tCache.Length && tCache[node] == null) {
						tCache[node] = anc[i];
					}
				}
				if (tCache[1] == null) {
					byte[] child = anc[h - 1];
					byte[] sibling = path[h - 1];
					tCache[1] = ((r >> (h - 1)) & 1) == 0 ? LmsEngine.ComputeNode(tDigest, I, 1, child, sibling) : LmsEngine.ComputeNode(tDigest, I, 1, sibling, child);
				}
			}
		}
		retained = new LmsPrivateKeyParameters.RetainedPath(q, path, anc);
		return path;
	}

	private byte[] CalcT(int r) {
		LMSigParameters sigParameters = SigParameters;
		IDigest tDigest = LmsEngine.CreateDigest(sigParameters);
		int h = sigParameters.H;
		int twoToh = 1 << h;
		// r is a base 1 index.
		if (r >= twoToh) {
			//
			// These can be pre generated at the time of key generation and held within the private key.
			// However it will cost memory to have them stick around.
			//
			CheckUsable();
			return LmsEngine.ComputeLeaf(tDigest, OtsParameters, I, r, r - twoToh, masterSecret);
		}
		byte[] t2r = FindT(2 * r);
		byte[] t2rPlus1 = FindT((2 * r + 1));
		return LmsEngine.ComputeNode(tDigest, I, r, t2r, t2rPlus1);
	}

	/// <summary>
	/// Populate the node cache with the top-of-tree nodes recovered from the optional trailing
	/// cache in a version 0 encoding, matching the state a freshly generated key reaches after its
	/// public key has been derived.
	/// </summary>
	/// <param name="cachedT">nodes indexed by tree node number; index 0 is unused, entries 1..n are cached.</param>
	internal virtual void PrimeTreeCache(byte[][] cachedT) {
		lock (tCache) {
			int limit = JavaMath.Min(cachedT.Length, tCache.Length);
			for (int r = 1; r < limit; r++) {
				if (cachedT[r] != null) {
					tCache[r] = cachedT[r];
				}
			}
		}
	}

	/// <summary>
	/// The root node if it is already in the cache, otherwise null. Unlike getPublicKey() this never
	/// computes it, so a caller can cross-check the root against an authoritative public key without
	/// paying for a tree rebuild when there is nothing cached (github #2414).
	/// </summary>
	internal virtual byte[] PeekRootT() {
		lock (tCache) {
			return tCache[1];
		}
	}

	/// <summary>
	/// Return true if the top of the Merkle tree is present in the node cache - either because
	/// this key has been used/queried, or because it was decoded from the optional trailing data in
	/// a version 0 encoding (see getEncoded). Used by the regression tests that verify tree-cache
	/// persistence.
	/// </summary>
	internal virtual bool IsTreeCachePrimed() {
		return PeekRootT() != null;
	}

	public override bool Equals(object o) {
		if ((object)this == (object)o) {
			return true;
		}
		if (o == null || this.GetType() != o.GetType()) {
			return false;
		}
		LmsPrivateKeyParameters that = (LmsPrivateKeyParameters)o;
		// a destroyed key no longer exposes its value, so it is only equal to itself.
		if (this.destroyed || that.destroyed) {
			return false;
		}
		return this.Index == that.Index && this.maxQ == that.maxQ && Arrays.AreEqual(this.I, that.I) && this.lmsParameters.Equals(that.lmsParameters) && Arrays.ConstantTimeAreEqual(this.masterSecret, that.masterSecret);
	}

	public override int GetHashCode() {
		//
		// Deliberately not getPublicKey().hashCode(): the root is only there if the tree cache
		// holds it, so on a freshly generated or decoded key that builds the whole Merkle tree -
		// 2^h LM-OTS public keys - from an implicit call no caller expects to cost anything. It is
		// also independent of q, so a key's hash does not move as it signs, and of the master
		// secret, so no function of the seed is handed out. Equal keys agree on every field used
		// here, so the equals() contract holds.
		//
		int hc = lmsParameters.GetHashCode();
		hc = 31 * hc + maxQ;
		hc = 31 * hc + Arrays.HashCode(I);
		return hc;
	}

	public override byte[] GetEncoded() {
		CheckUsable();
		int q = Index;
		//
		// NB there is no formal specification for the encoding of private keys.
		// It is implementation dependent.
		//
		// Format:
		//     version u32                 (0)
		//     type u32
		//     otstype u32
		//     I u8x16
		//     q u32
		//     maxQ u32
		//     master secret Length u32
		//     master secret u8[]
		//     tree cache node count u32   (n; the top-of-tree nodes 1..n) - optional
		//     tree cache nodes u8[]       (n * getSigParameters().getM() bytes) - optional
		//
		// The tree cache carries the top of the Merkle tree so that the first signature made after
		// the key is decoded does not have to rebuild the whole tree - which otherwise costs about
		// as much as key generation (see github #2365). The nodes are a deterministic function of I,
		// the master secret and the parameters and are independent of q, so persisting them leaks
		// nothing the (already encoded) master secret does not. The cache is appended after the
		// master secret rather than announced by a new version number, so a key written by this
		// method is still readable by releases that predate it: their decoder returns at the end of
		// the master secret and never looks at the trailing bytes.
		//
		// The whole of the in-memory cache is eligible, so a decoded key resumes with the cache it was
		// encoded with; findT computes any node not yet there.
		int cacheTop = tCache.Length;
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		LmsKeyParameters.U32str(0, bOut);
		// version
		LmsKeyParameters.U32str(lmsParameters.LMSigParam.GetType(), bOut);
		// type
		LmsKeyParameters.U32str(lmsParameters.LMOTSParam.GetType(), bOut);
		// ots type
		LmsKeyParameters.Bytes(I, bOut);
		// I at 16 bytes
		LmsKeyParameters.U32str(q, bOut);
		// q
		LmsKeyParameters.U32str(maxQ, bOut);
		// maximum q
		LmsKeyParameters.U32str(masterSecret.Length, bOut);
		// length of master secret.
		LmsKeyParameters.Bytes(masterSecret, bOut);
		// the master secret
		LmsKeyParameters.U32str(cacheTop - 1, bOut);
		// number of cached tree nodes (nodes 1 .. cacheTop-1)
		for (int r = 1; r < cacheTop; r++) {
			LmsKeyParameters.Bytes(FindT(r), bOut);
			// top-of-tree node r
		}
		return bOut.ToByteArray();
	}
}
