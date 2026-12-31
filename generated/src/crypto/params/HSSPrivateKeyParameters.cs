namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using ExhaustedPrivateKeyException = Org.BouncyCastle.Pqc.Crypto.ExhaustedPrivateKeyException;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

public partial class HssPrivateKeyParameters : LmsKeyParameters, ILmsContextBasedSigner, Destroyable {
	/// <summary>
	/// The component keys of an HSS hierarchy together with the chaining signatures that bind them:
	/// the public key of level i is signed by the key of level i - 1, and that signature is
	/// sig[i - 1].
	/// </summary>
	/// <remarks>
	/// The two move together - replacing an exhausted tree replaces both its key and the signature
	/// above it - so they are held as one immutable object and published by a single volatile
	/// write. A reader that has the reference has a coherent pair of them without taking the key's
	/// monitor, and without a window in which one has been replaced and the other has not.
	/// </remarks>
	internal sealed partial class Hierarchy {
		internal static HssPrivateKeyParameters.Hierarchy Copy(List<LmsPrivateKeyParameters> keys, List<LmsSignature> sig) {
			return new HssPrivateKeyParameters.Hierarchy(keys.ToArray<LmsPrivateKeyParameters>(new LmsPrivateKeyParameters[keys.Size()]), sig.ToArray<LmsSignature>(new LmsSignature[sig.Size()]));
		}

		internal readonly LmsPrivateKeyParameters[] keys;

		internal readonly LmsSignature[] sig;

		// Built once with the snapshot rather than per call, since the snapshot cannot change
		internal readonly List<LmsPrivateKeyParameters> keyList;

		internal readonly List<LmsSignature> sigList;

		/// <summary>Takes ownership of the arrays, which must not be modified afterwards.</summary>
		internal Hierarchy(LmsPrivateKeyParameters[] keys, LmsSignature[] sig) {
			this.keys = keys;
			this.sig = sig;
			this.keyList = Collections.UnmodifiableList(Arrays.AsList<LmsPrivateKeyParameters>(keys));
			this.sigList = Collections.UnmodifiableList(Arrays.AsList<LmsSignature>(sig));
		}

		internal int Size() {
			return keys.Length;
		}

		internal LmsPrivateKeyParameters GetKey(int index) {
			return keys[index];
		}

		internal LmsSignature GetSig(int index) {
			return sig[index];
		}

		internal List<LmsPrivateKeyParameters> GetKeyList() {
			return keyList;
		}

		internal List<LmsSignature> GetSigList() {
			return sigList;
		}

		internal LmsParameters[] GetLMSParameters() {
			LmsParameters[] parms = new LmsParameters[keys.Length];
			for (int i = 0; i < keys.Length; i++) {
				parms[i] = keys[i].LmsParameters;
			}
			return parms;
		}

		internal LmsPrivateKeyParameters[] CopyKeys() {
			return (LmsPrivateKeyParameters[])((LmsPrivateKeyParameters[])keys.Clone());
		}

		internal LmsSignature[] CopySig() {
			return (LmsSignature[])((LmsSignature[])sig.Clone());
		}

		internal bool HasUnconstructedLevel() {
			return keyList.Contains(null) || sigList.Contains(null);
		}

		/// <summary>
		/// The component keys, each as a length-prefixed encoding, followed by the chaining
		/// signatures the same way.
		/// </summary>
		internal void EncodeTo(ByteArrayOutputStream @out) {
			for (int i = 0; i < keys.Length; i++) {
				LmsKeyParameters.Bytes(keys[i].GetEncoded(), @out);
			}
			for (int i = 0; i < sig.Length; i++) {
				LmsKeyParameters.Bytes(sig[i].GetEncoded(), @out);
			}
		}
	}

	private readonly int l;

	private readonly bool isShard;

	// Replaced, never modified; written under this key's monitor and read without it (see Hierarchy).
	private volatile HssPrivateKeyParameters.Hierarchy hierarchy;

	private readonly long indexLimit;

	private long index = 0;

	private volatile bool destroyed;

	/// <summary>
	/// Generate an HSS private key: a root LMS key drawn from the parameters' random source, with
	/// the lower trees derived from it when the key is first positioned at index 0.
	/// </summary>
	public static HssPrivateKeyParameters Generate(HssKeyGenerationParameters parameters) {
		//
		// LmsPrivateKey can derive and hold the public key so we just use an array of those.
		//
		LmsPrivateKeyParameters[] keys = new LmsPrivateKeyParameters[parameters.Depth];
		LmsSignature[] sig = new LmsSignature[parameters.Depth - 1];
		LmsParameters rootLms = parameters.GetLmsParameters(0);
		//
		// Set the HSS key up with a valid root LMSPrivateKeyParameters and placeholders for the remaining LMS keys.
		// The placeholders pass enough information to allow the HSSPrivateKeyParameters to be properly reset to an
		// index of zero. Rather than repeat the same reset-to-index logic in this static method.
		//
		keys[0] = LmsPrivateKeyParameters.Generate(rootLms, parameters.Random);
		long hssKeyMaxIndex = 1L << rootLms.LMSigParam.H;
		for (int t = 1; t < keys.Length; t++) {
			LmsParameters lms = parameters.GetLmsParameters(t);
			int h = lms.LMSigParam.H;
			keys[t] = LmsPrivateKeyParameters.CreatePlaceholder(lms, 1 << h);
			hssKeyMaxIndex <<= h;
		}
		// if this has happened we're trying to generate a really large key
		// we'll use MAX_VALUE so that it's at least usable until someone upgrades the structure.
		if (hssKeyMaxIndex <= 0) {
			hssKeyMaxIndex = Long.MAX_VALUE;
		}
		return new HssPrivateKeyParameters(parameters.Depth, Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsPrivateKeyParameters>(Arrays.AsList<LmsPrivateKeyParameters>(keys)), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsSignature>(Arrays.AsList<LmsSignature>(sig)), 0, hssKeyMaxIndex);
	}

	public HssPrivateKeyParameters(LmsPrivateKeyParameters key, long index, long indexLimit) : base(true) {
		this.l = 1;
		this.hierarchy = new HssPrivateKeyParameters.Hierarchy(new LmsPrivateKeyParameters[] { key }, new LmsSignature[0]);
		this.index = index;
		this.indexLimit = indexLimit;
		this.isShard = false;
		//
		// Correct Intermediate LMS values will be constructed during reset to index.
		//
		ResetKeyToIndex();
	}

	public HssPrivateKeyParameters(int l, System.Collections.Generic.IList<global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsPrivateKeyParameters> keys, System.Collections.Generic.IList<global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsSignature> sig, long index, long indexLimit) : base(true) {
		List<LmsPrivateKeyParameters> keys_ = Org.BouncyCastle.Sharpen.NetCollections.From(keys, (List<LmsPrivateKeyParameters>)null);
		List<LmsSignature> sig_ = Org.BouncyCastle.Sharpen.NetCollections.From(sig, (List<LmsSignature>)null);
		// the same shape the decoder requires; resetKeyToIndex below indexes both lists against l
		if (l < 1 || l > 8) {
			throw new System.ArgumentException("L value of HSS private key out of range: " + l);
		}
		if (keys_.Size() != l) {
			throw new System.ArgumentException("HSS private key needs one component key per level");
		}
		if (sig_.Size() != l - 1) {
			throw new System.ArgumentException("HSS private key needs one chaining signature per level below the root");
		}
		if (index < 0 || indexLimit < 0 || index > indexLimit) {
			throw new System.ArgumentException("HSS private key index out of range: index=" + index + " indexLimit=" + indexLimit);
		}
		this.l = l;
		this.hierarchy = HssPrivateKeyParameters.Hierarchy.Copy(keys_, sig_);
		this.index = index;
		this.indexLimit = indexLimit;
		this.isShard = false;
		//
		// Correct Intermediate LMS values will be constructed during reset to index.
		//
		ResetKeyToIndex();
		// a null level is legitimate on the way in, for the reset above to fill, but not on the way out
		if (hierarchy.HasUnconstructedLevel()) {
			throw new System.ArgumentException("HSS private key has a level that was left unconstructed");
		}
	}

	/// <summary>
	/// Takes the hierarchy as it stands, which is immutable and so may be shared with the key it was
	/// taken from.
	/// </summary>
	private HssPrivateKeyParameters(int l, HssPrivateKeyParameters.Hierarchy hierarchy, long index, long indexLimit, bool isShard) : base(true) {
		this.l = l;
		this.hierarchy = hierarchy;
		this.index = index;
		this.indexLimit = indexLimit;
		this.isShard = isShard;
	}

	public static HssPrivateKeyParameters GetInstance(byte[] privEnc, byte[] pubEnc) {
		HssPrivateKeyParameters pKey = GetInstance(privEnc);
		HssPublicKeyParameters pubKey = HssPublicKeyParameters.GetInstance(pubEnc);
		// The public key that arrived alongside the private one is authoritative, so where the root
		// tree already carries its root node in the cache it costs nothing to confirm the two agree.
		// That catches a tree cache which is internally consistent but belongs to a different key -
		// the one corruption the node-by-node check in LMSPrivateKeyParameters cannot see. It is
		// deliberately skipped when the root is not cached: recomputing it there means rebuilding the
		// whole tree, which is the work the cache exists to avoid (github #2414).
		LmsPrivateKeyParameters root = pKey.GetRootKey();
		LmsPublicKeyParameters rootKey = pubKey.LmsPublicKey;
		if (pubKey.Level != pKey.Level || !global::Org.BouncyCastle.Utilities.Arrays.AreEqual(root.GetI(), rootKey.GetI()) || !root.SigParameters.Equals(rootKey.SigParameters) || !root.OtsParameters.Equals(rootKey.OtsParameters)) {
			throw new System.IO.IOException("HSS public key does not match the private key");
		}
		byte[] cachedRoot = root.PeekRootT();
		if (cachedRoot != null && !global::Org.BouncyCastle.Utilities.Arrays.AreEqual(cachedRoot, pubKey.LmsPublicKey.GetT1())) {
			throw new System.IO.IOException("HSS private key tree cache does not match the public key");
		}
		return pKey;
	}

	/// <summary>
	/// The HSS index and the component keys' one-time indices are two records of the same position in
	/// the key, and a decoded key whose records disagree is refused. RFC 8554 sec. 1 requires each
	/// one-time key to be used once; a stored key whose index has been rolled back while its
	/// component keys stayed advanced - a partial write, a restore from backup, a buggy storage layer
	/// - would otherwise sign a second message under a one-time key already used, and that signature
	/// would verify, so nothing would surface it. The check is the identity the two records satisfy:
	/// a level below the last contributes (q - 1) leaves of the levels beneath it, because its q has
	/// already advanced past the subtree it signed, and the last level contributes its q directly.
	/// Verified against every index of a two-level key and across a level boundary of a three-level
	/// one (github #2414).
	/// </summary>
	/// <remarks>
	/// Applied at decode only. The constructor is also reached from the hierarchy update, which
	/// rebuilds lower levels and is momentarily inconsistent by design; corrupt stored state can only
	/// arrive here.
	/// </remarks>
	private static void CheckIndexAgainstKeys(int d, LmsPrivateKeyParameters[] keys, long index) {
		long implied = keys[d - 1].GetIndex();
		int shift = 0;
		for (int i = d - 2; i >= 0; i--) {
			shift += keys[i + 1].SigParameters.H;
			if (shift >= 63) {
				// taller than the 64-bit index can address, so the two records cannot be compared
				return;
			}
			implied += ((long)keys[i].GetIndex() - 1L) << shift;
		}
		if (implied != index) {
			throw new System.IO.IOException("HSS private key index " + index + " does not match the component key indices, which imply " + implied);
		}
	}

	public static HssPrivateKeyParameters GetInstance(object src) {
		if (src is HssPrivateKeyParameters) {
			return (HssPrivateKeyParameters)src;
		}
		else if (src is System.IO.Stream and not InputStream) {
			return GetInstance(Streams.ReadAll(InputStream.From((System.IO.Stream)src)));
		}
		else if (src is DataInputStream) {
			int version = ((DataInputStream)src).ReadInt();
			if (version != 0 && version != 1) {
				throw new System.IO.IOException("unknown version for hss private key");
			}
			int d = ((DataInputStream)src).ReadInt();
			if (d < 1 || d > 8) {
				throw new System.IO.IOException("d value of HSS private key out of range: " + d);
			}
			long index = ((DataInputStream)src).ReadLong();
			long maxIndex = ((DataInputStream)src).ReadLong();
			if (index < 0 || maxIndex < 0 || index > maxIndex) {
				throw new System.IO.IOException("HSS private key index out of range: index=" + index + " maxIndex=" + maxIndex);
			}
			bool limited = ((DataInputStream)src).ReadBoolean();
			// Read once here, so every component key is held to the same limit
			int maxSeedLength = LmsPrivateKeyParameters.GetMaxSeedLength();
			LmsPrivateKeyParameters[] keys = new LmsPrivateKeyParameters[d];
			for (int t = 0; t < d; t++) {
				// The component keys share this stream with the keys and signatures that follow,
				// so whether each one carries the tree-cache field cannot be inferred from the
				// stream having more data - the encoding version says: a version 0 encoding
				// predates the tree cache and its component keys end at the master secret, a
				// version 1 component always carries the cache field (github #2365).
				keys[t] = LmsPrivateKeyParameters.ReadComponentKey((DataInputStream)src, maxSeedLength, version != 0);
			}
			LmsSignature[] signatures = new LmsSignature[d - 1];
			for (int t = 0; t < d - 1; t++) {
				signatures[t] = LmsSignature.GetInstance(src);
			}
			CheckIndexAgainstKeys(d, keys, index);
			return new HssPrivateKeyParameters(d, new HssPrivateKeyParameters.Hierarchy(keys, signatures), index, maxIndex, limited);
		}
		else if (src is byte[]) {
			InputStream @in = null;
			try {
				@in = new DataInputStream(new ByteArrayInputStream((byte[])src));
				System.Exception hssFailure;
				try {
					return GetInstance(@in);
				}
				catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
					hssFailure = e;
				}
				try {
					// old style single LMS key.
					LmsPrivateKeyParameters lmsKey = LmsPrivateKeyParameters.GetInstance(src);
					return new HssPrivateKeyParameters(lmsKey, lmsKey.GetIndex(), lmsKey.IndexLimit);
				}
				catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
					//
					// Neither shape parsed. The retry as a single LMS key is a compatibility path for
					// encodings that predate HSS, so when it fails too the HSS failure is the one worth
					// reporting - it is what the field checks raise - rather than the retry complaining
					// about a version field it was never going to match. Reporting the retry's exception
					// masked the real reason a key was rejected, which is how the field checks below
					// looked absent through this entry point (github #2414).
					//
					if (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(hssFailure)) {
						throw (System.Exception)hssFailure;
					}
					if (hssFailure is System.IO.IOException) {
						throw (System.IO.IOException)hssFailure;
					}
					throw Exceptions.IoException(hssFailure.Message, hssFailure);
				}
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

	public virtual int L {
		get {
			return l;
		}
	}

	public virtual long GetIndex() {
		lock (this) {
			return index;
		}
	}

	public virtual LmsParameters[] LmsParameters {
		get {
			return hierarchy.GetLMSParameters();
		}
	}

	internal virtual void IncIndex() {
		lock (this) {
			index++;
		}
	}

	/// <summary>
	/// Advance the key past its current index without signing with it, replacing exhausted lower
	/// trees as a signature would. Used by the tests to walk a key through the RFC 8554 vectors.
	/// </summary>
	internal virtual void IncrementIndex() {
		lock (this) {
			RangeTestKeys();
			IncIndex();
			hierarchy.GetKey(l - 1).IncIndex();
		}
	}

	private static HssPrivateKeyParameters MakeCopy(HssPrivateKeyParameters privateKeyParameters) {
		try {
			return GetInstance(privateKeyParameters.GetEncoded());
		}
		catch (System.Exception ex) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(ex)) {
			throw new Org.BouncyCastle.Sharpen.RuntimeException(ex.Message, ex);
		}
	}

	/// <summary>
	/// Return true if this key was split off another with <see cref="HssPrivateKeyParameters.ExtractKeyShard"/> and so
	/// covers a sub-range of that key's indexes.
	/// </summary>
	public virtual bool IsShard {
		get {
			return isShard;
		}
	}

	/// <summary>Return the index one past the last this key may sign with.</summary>
	public virtual long IndexLimit {
		get {
			return indexLimit;
		}
	}

	public virtual long GetUsagesRemaining() {
		return IndexLimit - GetIndex();
	}

	internal virtual LmsPrivateKeyParameters GetRootKey() {
		return hierarchy.GetKey(0);
	}

	/// <summary>Return a key that can be used usageCount times.</summary>
	/// <param name="usageCount">the number of usages the key should have.</param>
	/// <returns>a key based on the current key that can be used usageCount times.</returns>
	/// <remarks>Note: this will use the range [index...index + usageCount) for the current key.</remarks>
	public virtual HssPrivateKeyParameters ExtractKeyShard(int usageCount) {
		lock (this) {
			CheckDestroyed();
			if (usageCount < 0) {
				throw new System.ArgumentException("usageCount cannot be negative");
			}
			if (usageCount > indexLimit - index) {
				throw new System.ArgumentException("usageCount exceeds usages remaining in current leaf");
			}
			long shardIndex = index;
			long shardIndexLimit = index + usageCount;
			// Move this key's index along
			index = shardIndexLimit;
			// The hierarchy is shared with this key rather than copied: makeCopy re-parses the
			// encoding, so the shard that escapes has component keys of its own either way.
			HssPrivateKeyParameters shard = MakeCopy(new HssPrivateKeyParameters(l, hierarchy, shardIndex, shardIndexLimit, true));
			ResetKeyToIndex();
			return shard;
		}
	}

	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsPrivateKeyParameters> Keys {
		get {
			var now = hierarchy;
			return now.NetKeys ??= Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsPrivateKeyParameters>(now.GetKeyList());
		}
	}

	internal virtual System.Collections.Generic.IList<LmsSignature> GetSig() {
		var now = hierarchy;
		return now.NetSig ??= Org.BouncyCastle.Sharpen.NetCollections.ToList<LmsSignature>(now.GetSigList());
	}

	/// <summary>
	/// Reset to index will ensure that all LMS keys are correct for a given HSS index value.
	/// Normally LMS keys are updated in sync with their parent HSS key but in cases of sharding
	/// the normal monotonic updating does not apply and the state of the LMS keys needs to be
	/// reset to match the current HSS index.
	/// </summary>
	/// <remarks>
	/// Should only be called under the monitor (lock) or during construction before the instance escapes.
	/// </remarks>
	private void ResetKeyToIndex() {
		// Extract the original keys
		HssPrivateKeyParameters.Hierarchy oldHierarchy = hierarchy;
		long[] qTreePath = new long[oldHierarchy.Size()];
		long q = this.index;
		for (int t = oldHierarchy.Size() - 1; t >= 0; t--) {
			LMSigParameters sigParameters = oldHierarchy.GetKey(t).SigParameters;
			int mask = (1 << sigParameters.H) - 1;
			qTreePath[t] = q & mask;
			q >>>= sigParameters.H;
		}
		bool changed = false;
		LmsPrivateKeyParameters[] keys = oldHierarchy.CopyKeys();
		LmsSignature[] sig = oldHierarchy.CopySig();
		LmsPrivateKeyParameters rootKey = keys[0];
		//
		// We need to replace the root key to a new q value; the last level reads the derived
		// value itself, which for a single level hierarchy is the root.
		//
		bool rootQMatch = (qTreePath.Length > 1) ? qTreePath[0] == rootKey.GetIndex() - 1 : qTreePath[0] == rootKey.GetIndex();
		if (!rootQMatch) {
			//
			// Only the position moves - the root's identifier, seed and parameter sets are its own
			// and cannot have changed - so this is the same tree at a different one-time key, and
			// the repositioned key keeps the tree the root has already built.
			//
			CheckNotRewound(0, rootKey.GetIndex() - (qTreePath.Length > 1 ? 1 : 0), qTreePath[0]);
			rootKey = rootKey.RepositionTo((int)qTreePath[0]);
			keys[0] = rootKey;
			changed = true;
		}
		for (int i = 1; i < qTreePath.Length; i++) {
			LmsPrivateKeyParameters parentKey = keys[i - 1];
			var child = parentKey.DeriveChildKey((int)qTreePath[i - 1]);
			byte[] childI = child.Item1;
			byte[] childSeed = child.Item2;
			LmsPrivateKeyParameters oldKey = keys[i];
			//
			// Q values in LMS keys post increment after they are used.
			// For intermediate keys they will always be out by one from the derived q value (qValues[i])
			// For the end key its value will match so no correction is required.
			//
			bool lmsQMatch = (i < qTreePath.Length - 1) ? qTreePath[i] == oldKey.GetIndex() - 1 : qTreePath[i] == oldKey.GetIndex();
			//
			// Equality is I and seed being equal and the lmsQMath.
			// I and seed are derived from this nodes parent and will change if the parent q, I, seed changes.
			//
			bool seedEquals = oldKey.HasIdentity(childI, childSeed);
			if (!seedEquals) {
				//
				// This means the parent has changed.
				//
				ReplaceLevel(keys, sig, i, oldKey.LmsParameters, (int)qTreePath[i], childI, childSeed);
				changed = true;
			}
			else if (!lmsQMatch) {
				//
				// Q is different, but seedEquals says the identifier and seed are not, so this is
				// the same tree at a different one-time key: reposition within it rather than
				// rebuild it. The public key is unchanged either way, so the chaining signature
				// above it still stands and does not need making again.
				//
				CheckNotRewound(i, oldKey.GetIndex() - (i < qTreePath.Length - 1 ? 1 : 0), qTreePath[i]);
				keys[i] = oldKey.RepositionTo((int)qTreePath[i]);
				changed = true;
			}
		}
		if (changed) {
			// We mutate the HSS key here! Under the caller's monitor, per the contract above.
			hierarchy = new HssPrivateKeyParameters.Hierarchy(keys, sig);
		}
	}

	/// <summary>
	/// A component key whose identifier and seed are unchanged is the same tree, and moving it back
	/// within that tree would hand out one-time keys it has already used; a signature made with one
	/// verifies, so nothing later would surface it. Every route here that the key controls moves
	/// forward or stays put - extractKeyShard advances the index, and a decoded key's index already
	/// agrees with its component keys - so a position behind the key can only be a stale index
	/// supplied to the public constructor, and it is refused rather than acted on.
	/// </summary>
	/// <param name="level">the level being repositioned, for the message.</param>
	/// <param name="currentQ">
	/// the one-time key the level has advanced to (its q, less the post-increment of a
	///                 level that has signed the one beneath it).
	/// </param>
	/// <param name="targetQ">the one-time key the index asks for.</param>
	private static void CheckNotRewound(int level, long currentQ, long targetQ) {
		if (targetQ < currentQ) {
			throw new System.ArgumentException("HSS private key index would move level " + level + " back from one-time key " + currentQ + " to " + targetQ);
		}
	}

	public virtual HssPublicKeyParameters GetPublicKey() {
		lock (this) {
			return new HssPublicKeyParameters(l, GetRootKey().GetPublicKey());
		}
	}

	/// <summary>
	/// Check the key has an index left to sign with, and replace every lower tree that has used
	/// all of its one-time keys with the next one its parent derives (RFC 8554 sec. 6.1).
	/// </summary>
	internal void RangeTestKeys() {
		lock (this) {
			if (index >= indexLimit) {
				throw new ExhaustedPrivateKeyException("hss private key" + (isShard ? " shard" : "") + " is exhausted");
			}
			int L = l;
			int d = L;
			HssPrivateKeyParameters.Hierarchy currentHierarchy = this.hierarchy;
			while (true) {
				LmsPrivateKeyParameters key = currentHierarchy.GetKey(d - 1);
				// The whole tree, not the key's own maxQ: a component key given a narrower usage limit is
				// left to refuse for itself once it reaches it. Judging it by maxQ would replace the level
				// with a fresh full tree, lifting a limit the caller set and spending a one-time key of the
				// level above to sign it (testNarrowedComponentKeyIsNotReplaced).
				int keyIndexLimit = 1 << key.SigParameters.H;
				// < rather than !=: an index above 2^h steps straight over an equality test
				// (github #2414). Decode now rejects such a q, so this is belt and braces.
				if (key.GetIndex() < keyIndexLimit) {
					break;
				}
				if (--d == 0) {
					throw new ExhaustedPrivateKeyException("hss private key" + (isShard ? " shard" : "") + " has no one-time keys left at any level");
				}
			}
			if (d < L) {
				ReplaceExhaustedKeys(d);
			}
		}
	}

	/// <summary>
	/// Replace the exhausted trees, at levels d and below, with fresh ones. Each is derived from the
	/// current one-time key of the level above it, and has its public key signed by that key.
	/// </summary>
	/// <remarks>
	/// Should only be called under the monitor (lock): the new trees are derived from the hierarchy
	/// this reads, so the read and the write have to be one step. The rebuilt levels are published
	/// as a single hierarchy, since one rebuilt only as far as level i pairs the fresh tree at
	/// level i with the signature over the exhausted one it replaced.
	/// </remarks>
	private void ReplaceExhaustedKeys(int d) {
		HssPrivateKeyParameters.Hierarchy oldHierarchy = hierarchy;
		LmsPrivateKeyParameters[] newKeys = oldHierarchy.CopyKeys();
		LmsSignature[] newSig = oldHierarchy.CopySig();
		for (; d < l; ++d) {
			// Each level below the first takes its parent from the level rebuilt on the previous pass
			var child = newKeys[d - 1].DeriveChildKey();
			byte[] childI = child.Item1;
			byte[] childSeed = child.Item2;
			// The replacement keeps the parameters of the key it replaces
			LmsPrivateKeyParameters oldKey = newKeys[d];
			ReplaceLevel(newKeys, newSig, d, oldKey.LmsParameters, 0, childI, childSeed);
		}
		// The replaced keys and the signatures over them reach readers together
		hierarchy = new HssPrivateKeyParameters.Hierarchy(newKeys, newSig);
	}

	/// <summary>
	/// Replace level d of a hierarchy: an LMS private key positioned at index q (RFC 8554 sec. 5.2, Algorithm 5)
	/// built from the identifier and seed the level above derived for it, together with the chaining signature
	/// over its public key, which the level above makes by consuming one of its one-time keys (sec. 6.1).
	/// Writes keys[d] and sig[d - 1]; keys[d - 1] must already be the level above.
	/// </summary>
	private static void ReplaceLevel(LmsPrivateKeyParameters[] keys, LmsSignature[] sig, int d, LmsParameters lmsParameters, int q, byte[] I, byte[] masterSecret) {
		//
		// RFC 8554 recommends the digest used in LMS and LMOTS be of the same strength to protect against
		// attackers going after the weaker of the two digests. This is not enforced here!
		//
		LmsPrivateKeyParameters key = new LmsPrivateKeyParameters(lmsParameters, q, I, 1 << lmsParameters.LMSigParam.H, masterSecret);
		LmsContext context = keys[d - 1].GenerateLmsContext();
		byte[] encoded = key.GetPublicKey().ToByteArray();
		context.BlockUpdate(encoded, 0, encoded.Length);
		keys[d] = key;
		sig[d - 1] = LmsEngine.GenerateSign(context);
	}

	public override bool Equals(object o) {
		if ((object)this == (object)o) {
			return true;
		}
		if (o == null || this.GetType() != o.GetType()) {
			return false;
		}
		HssPrivateKeyParameters that = (HssPrivateKeyParameters)o;
		if (this.l != that.l || this.isShard != that.isShard || this.indexLimit != that.indexLimit) {
			return false;
		}
		// a destroyed key no longer exposes its value, so it is only equal to itself.
		if (this.destroyed || that.destroyed) {
			return false;
		}
		//
		// The index and the hierarchy both move as exhausted trees are replaced, and they move
		// together, so read each key's pair in one synchronized block to get a snapshot no
		// unsynchronized reader could tear. The hierarchy is immutable and replaced rather than
		// modified, so a captured reference stays a coherent view after the lock drops. Neither
		// monitor is held while the other is taken, so a.equals(b) racing b.equals(a) cannot
		// deadlock.
		//
		long thisIndex;
		HssPrivateKeyParameters.Hierarchy thisHierarchy;
		lock (this) {
			thisIndex = this.index;
			thisHierarchy = this.hierarchy;
		}
		long thatIndex;
		HssPrivateKeyParameters.Hierarchy thatHierarchy;
		lock (that) {
			thatIndex = that.index;
			thatHierarchy = that.hierarchy;
		}
		return thisIndex == thatIndex && thisHierarchy.GetKeyList().Equals(thatHierarchy.GetKeyList()) && thisHierarchy.GetSigList().Equals(thatHierarchy.GetSigList());
	}

	public override byte[] GetEncoded() {
		lock (this) {
			//
			// Private keys are implementation dependent.
			//
			CheckDestroyed();
			// Version 1: the component keys carry the mandatory tree-cache field their getEncoded
			// appends; a version 0 encoding (any release before the tree cache) carries them without
			// it. The version dispatch in getInstance is what keeps the shared stream unambiguous.
			ByteArrayOutputStream bOut = new ByteArrayOutputStream();
			LmsKeyParameters.U32str(1, bOut);
			// Version.
			LmsKeyParameters.U32str(l, bOut);
			LmsKeyParameters.U64str(index, bOut);
			LmsKeyParameters.U64str(indexLimit, bOut);
			bOut.Write(isShard ? 1 : 0);
			// Depth
			hierarchy.EncodeTo(bOut);
			return bOut.ToByteArray();
		}
	}

	public override int GetHashCode() {
		//
		// Deliberately not getPublicKey().hashCode(): that reaches the root key's tree, which is
		// only built if the node cache does not already hold it - 2^h LM-OTS public keys from an
		// implicit call no caller expects to cost anything. The fields used here are the ones that
		// do not move as the key signs: the root key material is fixed (resetKeyToIndex only
		// repositions it, and LMSPrivateKeyParameters.hashCode is itself index-independent),
		// whereas index, keys and sig all change. Equal keys agree on all of these, so the
		// equals() contract holds.
		//
		int hc = l;
		hc = 31 * hc + (isShard ? 1 : 0);
		hc = 31 * hc + (int)(indexLimit ^ (indexLimit >>> 32));
		hc = 31 * hc + GetRootKey().GetHashCode();
		return hc;
	}

	protected virtual object Clone() {
		return MakeCopy(this);
	}

	public virtual LmsContext GenerateLmsContext() {
		LmsSignature[] signatures;
		LmsPublicKeyParameters[] publicKeys;
		LmsContext context;
		int L = this.L;
		// the HSS index and the bottom key's q are two records of one position: claim both here,
		// bottom key first so an exhausted one leaves each untouched.
		lock (this) {
			CheckDestroyed();
			RangeTestKeys();
			// After the range test, which replaces the levels it finds exhausted
			HssPrivateKeyParameters.Hierarchy hierarchy = this.hierarchy;
			LmsPrivateKeyParameters nextKey = hierarchy.GetKey(L - 1);
			// Step 2. Stand in for sig[L-1]
			int i = 0;
			signatures = new LmsSignature[L - 1];
			publicKeys = new LmsPublicKeyParameters[L - 1];
			while (i < L - 1) {
				signatures[i] = hierarchy.GetSig(i);
				publicKeys[i] = hierarchy.GetKey(i + 1).GetPublicKey();
				i = i + 1;
			}
			context = nextKey.GenerateLmsContext();
			//
			// increment the index.
			//
			this.IncIndex();
		}
		return LmsEngine.WithSignedPublicKeys(context, signatures, publicKeys);
	}

	public virtual byte[] GenerateSignature(LmsContext context) {
		return LmsEngine.GenerateHssSignature(L, context);
	}

	/// <summary>Destroy this key, zeroizing the master secret of every tree in the hierarchy.</summary>
	/// <remarks>
	/// The chaining signatures, the indexes and the component keys' identifiers and cached tree
	/// nodes are retained - none of them is secret, and the public key stays derivable where the
	/// root tree's root node is already cached. After destruction <see cref="HssPrivateKeyParameters.IsDestroyed"/> returns
	/// true and <see cref="HssPrivateKeyParameters.GetEncoded"/>, <see cref="HssPrivateKeyParameters.GenerateLmsContext"/> and
	/// <see cref="HssPrivateKeyParameters.ExtractKeyShard"/> throw <c>IllegalStateException</c>; a signature attempt
	/// fails before its index is claimed. Shards split off this key before it was destroyed are
	/// independent copies and are unaffected.
	/// </remarks>
	public virtual void Destroy() {
		lock (this) {
			if (!destroyed) {
				destroyed = true;
				foreach (LmsPrivateKeyParameters key in hierarchy.GetKeyList()) {
					key.Destroy();
				}
			}
		}
	}

	public virtual bool IsDestroyed() {
		return destroyed;
	}

	private void CheckDestroyed() {
		if (destroyed) {
			throw new System.InvalidOperationException("key destroyed");
		}
	}
}
