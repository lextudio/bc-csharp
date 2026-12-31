namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bds = Org.BouncyCastle.Crypto.Signers.Xmss.Bds;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;
using XmssEngine = Org.BouncyCastle.Crypto.Signers.Xmss.XmssEngine;

/// <summary>XMSS Private Key.</summary>
public sealed partial class XmssPrivateKeyParameters : XmssKeyParameters, IEncodable, Destroyable {
	/// <summary>XMSS parameters object.</summary>
	private readonly XmssParameters @params;

	/// <summary>Secret for the derivation of WOTS+ secret keys.</summary>
	private readonly byte[] secretKeySeed;

	/// <summary>
	/// Secret for the randomization of message digests during signature
	/// creation.
	/// </summary>
	private readonly byte[] secretKeyPRF;

	/// <summary>Public seed for the randomization of hashes.</summary>
	private readonly byte[] publicSeed;

	/// <summary>Public root of binary tree.</summary>
	private readonly byte[] root;

	/// <summary>BDS state.</summary>
	private volatile Bds bdsState;

	private volatile bool destroyed;

	private XmssPrivateKeyParameters(XmssPrivateKeyParameters.Builder builder) : base(true, builder.@params.TreeDigest) {
		int n = builder.@params.TreeDigestSize;
		byte[] privateKey = builder.privateKey;
		if (privateKey != null) {
			/* import */
			XmssPrivateKeyCodec codec = XmssPrivateKeyCodec.Decode(privateKey, XmssPrivateKeyCodec.XMSS_INDEX_SIZE, builder.@params.Height, n);
			// the codec answers in the width the XMSS^MT index needs; this family's is an int
			// everywhere else in the class, and the index check the codec has already made bounds
			// it by 2^30, so nothing is lost narrowing it here
			int index = (int)codec.GetIndex();
			secretKeySeed = codec.GetSecretKeySeed();
			secretKeyPRF = codec.GetSecretKeyPRF();
			publicSeed = codec.GetPublicSeed();
			root = codec.GetRoot();
			byte[] bdsStateBinary = codec.GetBDSState();
			try {
				Bds bdsImport = XmssEngine.GetBDSFromEncoding(bdsStateBinary, publicSeed);
				// the stored state says how the key's tree was built, and the key has to go on
				// building it that way whatever parameter set it was asked for under: a key whose
				// state does not record that it was generated the SP 800-208 way was written by BC
				// 1.87 and earlier, and its public key was computed from their WOTS+ key derivation and,
				// at n = 24, their hash prefix
				@params = builder.@params.WithLegacy(XmssEngine.IsLegacy(bdsImport));
				bdsState = bdsImport.WithWOTSDigest(@params.TreeDigestOID, @params.TreeDigestSize);
				bdsState.Validate(@params, index);
				bdsState.ValidateRoot(root);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalArgumentException(e.Message, e);
			}
			catch (ClassNotFoundException e) {
				throw Exceptions.IllegalArgumentException(e.Message, e);
			}
			catch (System.InvalidOperationException e) {
				throw Exceptions.IllegalArgumentException(e.Message, e);
			}
		}
		else {
			/* set */
			// a state handed in says how the key it belongs to was generated, as a decoded one does
			// above, and the parameter set follows it: the legacy ASN.1 form XmssKeyUtil reads
			// builds the parameter set from the OID and hands over a state decoded from a key BC
			// 1.87 and earlier wrote. Without one, see below.
			XmssParameters keyParams = (builder.bdsState != null) ? builder.@params.WithLegacy(XmssEngine.IsLegacy(builder.bdsState)) : builder.@params;
			byte[] tmpSecretKeySeed = builder.secretKeySeed;
			secretKeySeed = XmssEngine.ValidateOrAllocate(tmpSecretKeySeed, n, "secretKeySeed");
			byte[] tmpSecretKeyPRF = builder.secretKeyPRF;
			secretKeyPRF = XmssEngine.ValidateOrAllocate(tmpSecretKeyPRF, n, "secretKeyPRF");
			byte[] tmpPublicSeed = builder.publicSeed;
			publicSeed = XmssEngine.ValidateOrAllocate(tmpPublicSeed, n, "publicSeed");
			byte[] tmpRoot = builder.root;
			root = XmssEngine.ValidateOrAllocate(tmpRoot, n, "root");
			Bds tmpBDSState = builder.bdsState;
			if (tmpBDSState != null) {
				bdsState = tmpBDSState;
			}
			else {
				bdsState = XmssEngine.CreateBDS(keyParams, tmpPublicSeed, tmpSecretKeySeed, builder.index);
				// A key built from its seeds alone - a legacy ASN.1 encoding carrying no state, or a
				// caller restoring a key it stored that way - has no record of how it was generated,
				// and one BC 1.87 and earlier generated has to go on deriving its one-time keys the way
				// they did. Its root says which it is: a tree built the legacy way that arrives at
				// the root the key declares, where the SP 800-208 one does not, is a key of those
				// releases. A key declaring no root, or a root neither tree has, is taken as given.
				if (!keyParams.HasLegacyKeyDerivation() && !Arrays.AreAllZeroes(root, 0, root.Length) && !HasRoot(bdsState, root)) {
					XmssParameters legacyParams = keyParams.WithLegacy(true);
					Bds legacyState = XmssEngine.CreateBDS(legacyParams, tmpPublicSeed, tmpSecretKeySeed, builder.index);
					if (HasRoot(legacyState, root)) {
						keyParams = legacyParams;
						bdsState = legacyState;
					}
				}
			}
			@params = keyParams;
			if (builder.maxIndex >= 0 && builder.maxIndex != bdsState.MaxIndex) {
				throw new System.ArgumentException("maxIndex set but not reflected in state");
			}
			try {
				bdsState.Validate(@params, builder.index);
				if (builder.bdsState != null) {
					// only a restored state carries a root worth comparing: one built here is
					// computed from the seeds, and a key built without a root carries zeros
					bdsState.ValidateRoot(builder.root);
				}
			}
			catch (System.InvalidOperationException e) {
				throw Exceptions.IllegalArgumentException(e.Message, e);
			}
		}
	}

	public long UsagesRemaining {
		get {
			lock (this) {
				return this.bdsState.MaxIndex - this.Index + 1;
			}
		}
	}

	public byte[] GetEncoded() {
		lock (this) {
			return ToByteArray();
		}
	}

	public XmssPrivateKeyParameters RollKey() {
		lock (this) {
			CheckDestroyed();
			/* prepare authentication path for next leaf */
			if (bdsState.Index < bdsState.MaxIndex) {
				bdsState = XmssEngine.GetNextBDSState(bdsState, publicSeed, secretKeySeed);
			}
			else {
				bdsState = new Bds(@params, bdsState.MaxIndex, bdsState.MaxIndex + 1);
				// no more nodes left.
			}
			return this;
		}
	}

	public XmssPrivateKeyParameters GetNextKey() {
		lock (this) {
			return this.ExtractKeyShard(1);
		}
	}

	/// <summary>Return a key that can be used usageCount times.</summary>
	/// <param name="usageCount">the number of usages the key should have.</param>
	/// <returns>a key based on the current key that can be used usageCount times.</returns>
	/// <remarks>Note: this will use the range [index...index + usageCount) for the current key.</remarks>
	public XmssPrivateKeyParameters ExtractKeyShard(int usageCount) {
		lock (this) {
			CheckDestroyed();
			// both refusals through the one check the XMSS^MT key uses, so the two messages a
			// caller tells the two cases apart by are written down once. Inside the monitor
			// because the count it is checked against is this key's, and a signature landing
			// between the check and the shard would leave the shard covering a leaf already spent.
			long usagesRemaining = UsagesRemaining;
			XmssEngine.ValidateShardSize(usageCount, usagesRemaining);
			/* prepare authentication path for next leaf */
			XmssPrivateKeyParameters keyParams = (new XmssPrivateKeyParameters.Builder(@params)).WithSecretKeySeed(secretKeySeed).WithSecretKeyPRF(secretKeyPRF).WithPublicSeed(publicSeed).WithRoot(root).WithIndex(Index).WithOwnedBDSState(bdsState.WithMaxIndex(bdsState.Index + usageCount - 1, @params.TreeDigestOID, @params.TreeDigestSize)).Build();
			if (usageCount == usagesRemaining) {
				this.bdsState = new Bds(@params, bdsState.MaxIndex, Index + usageCount);
				// we're finished.
			}
			else {
				// update the tree to the new index.
				for (int i = 0; i != usageCount; i++) {
					this.bdsState = XmssEngine.GetNextBDSState(bdsState, publicSeed, secretKeySeed);
				}
			}
			return keyParams;
		}
	}

	/// <summary>
	/// Whether a traversal state has the root a key declares; a state with no root, an exhausted
	/// key's, has nothing to disagree with.
	/// </summary>
	private static bool HasRoot(Bds state, byte[] root) {
		try {
			state.ValidateRoot(root);
			return true;
		}
		catch (System.InvalidOperationException e) {
			return false;
		}
	}

	public partial class Builder {
		/* mandatory */
		internal readonly XmssParameters @params;

		/* optional */
		internal int index = 0;

		internal int maxIndex = -1;

		internal byte[] secretKeySeed = null;

		internal byte[] secretKeyPRF = null;

		internal byte[] publicSeed = null;

		internal byte[] root = null;

		internal Bds bdsState = null;

		internal byte[] privateKey = null;

		public Builder(XmssParameters @params) {
			if (@params == null) {
				throw new System.ArgumentNullException(null, "params == null");
			}
			this.@params = @params;
		}

		public virtual XmssPrivateKeyParameters.Builder WithIndex(int val) {
			index = val;
			return this;
		}

		public virtual XmssPrivateKeyParameters.Builder WithMaxIndex(int val) {
			maxIndex = val;
			return this;
		}

		public virtual XmssPrivateKeyParameters.Builder WithSecretKeySeed(byte[] val) {
			secretKeySeed = Arrays.Clone(val);
			return this;
		}

		public virtual XmssPrivateKeyParameters.Builder WithSecretKeyPRF(byte[] val) {
			secretKeyPRF = Arrays.Clone(val);
			return this;
		}

		public virtual XmssPrivateKeyParameters.Builder WithPublicSeed(byte[] val) {
			publicSeed = Arrays.Clone(val);
			return this;
		}

		public virtual XmssPrivateKeyParameters.Builder WithRoot(byte[] val) {
			root = Arrays.Clone(val);
			return this;
		}

		public virtual XmssPrivateKeyParameters.Builder WithBDSState(Bds valBDS) {
			//
			// Copy, do not adopt, as the XMSS^MT builder does. Rolling the key replaces its state
			// rather than advancing the one it holds, but a signature still marks the state it
			// spent in place - XMSSEngine's markUsed() - so two keys sharing one BDS share that
			// record: one key's signature marks the other's state, and the other is then refused
			// by the check that reads the mark, having signed nothing. It travels the other way
			// too, a caller keeping the state it passed in seeing its own copy marked by a key it
			// has handed it to.
			//
			bdsState = valBDS.WithMaxIndex(valBDS.MaxIndex, @params.TreeDigestOID, @params.TreeDigestSize);
			return this;
		}

		/// <summary>
		/// As <see cref="XmssPrivateKeyParameters.Builder.WithBDSState"/>, for a state the caller has just built and shares with
		/// nothing: it is adopted rather than copied a second time. Package private for the reason
		/// the XMSS^MT sibling gives - a public way of asking the key to adopt a state is the
		/// sharing defect the copy prevents, offered as an option.
		/// </summary>
		internal virtual XmssPrivateKeyParameters.Builder WithOwnedBDSState(Bds valBDS) {
			bdsState = valBDS;
			return this;
		}

		public virtual XmssPrivateKeyParameters.Builder WithPrivateKey(byte[] privateKeyVal) {
			privateKey = Arrays.Clone(privateKeyVal);
			return this;
		}

		public virtual XmssPrivateKeyParameters Build() {
			if (!((privateKey != null) || (publicSeed != null && secretKeySeed != null))) {
				throw new System.InvalidOperationException("publicSeed or secretKeySeed is null");
			}
			return new XmssPrivateKeyParameters(this);
		}
	}

	/// <remarks>Deprecated. use getEncoded() - this method will become private.</remarks>
	public byte[] ToByteArray() {
		lock (this) {
			CheckDestroyed();
			XmssPrivateKeyCodec.State state = State();
			return XmssPrivateKeyCodec.Encode(state.GetIndex(), XmssPrivateKeyCodec.XMSS_INDEX_SIZE, secretKeySeed, secretKeyPRF, publicSeed, root, state.GetEncoded());
		}
	}

	public int Index {
		get {
			return bdsState.Index;
		}
	}

	public byte[] SecretKeySeed {
		get {
			return CloneWithCheck(secretKeySeed);
		}
	}

	public byte[] SecretKeyPRF {
		get {
			return CloneWithCheck(secretKeyPRF);
		}
	}

	public byte[] PublicSeed {
		get {
			return Arrays.Clone(publicSeed);
		}
	}

	public byte[] Root {
		get {
			return Arrays.Clone(root);
		}
	}

	public Bds BDSState {
		get {
			return bdsState;
		}
	}

	public XmssParameters Parameters {
		get {
			return @params;
		}
	}

	/// <summary>
	/// Whether these are the same key at the same position, which for a stateful key means the same
	/// traversal state too.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Both halves of that are <c>XMSSPrivateKeyCodec</c>'s, beside the layout they are over:
	/// <c>Fields</c> is the seven things decided ahead of the state and <c>State</c> is the
	/// state, each taken from one key under that key's own monitor and never both at once, and
	/// <c>fieldsEqual</c> and <c>stateEqual</c> compare them. <c>XMSSMTPrivateKeyParameters</c>
	/// held a line for line copy of all of it. What is left here is a snapshot per key and the two
	/// calls over them, joined with <c>&amp;&amp;</c> because what the fields decide is whether the state
	/// is compared at all - the codec says why the short circuit goes there and nowhere inside.
	/// </para><para>
	/// The comparison belongs on this class rather than on the provider key that wraps it because
	/// every part of it does: the monitor a signature is taken under is this object's, the fields
	/// are this object's, and a caller reaching in through the accessors gets a clone of each array
	/// and no way to hold any two of them still. <c>HSSPrivateKeyParameters</c> does the same for
	/// the other stateful family in this package, leaving <c>BCLMSPrivateKey.equals()</c> a single
	/// delegating line, and <c>BCXMSSPrivateKey</c> is now that line as well. It carries the tree
	/// digest a second time, as the OID it was constructed with, and no longer compares it: that
	/// OID is <c>params.getTreeDigestOID()</c> at every route a key is built by - generation, a
	/// PKCS#8 round trip, extractKeyShard, and the key a signature hands back - so the first
	/// comparison the codec makes is the comparison it was making.
	/// </para>
	/// </remarks>
	public override bool Equals(object o) {
		if ((object)this == (object)o) {
			return true;
		}
		if (o == null || this.GetType() != o.GetType()) {
			return false;
		}
		XmssPrivateKeyParameters that = (XmssPrivateKeyParameters)o;
		return XmssPrivateKeyCodec.FieldsEqual(this.Fields(), that.Fields()) && XmssPrivateKeyCodec.StateEqual(this.State(), that.State());
	}

	/// <summary>
	/// The values <c>XMSSPrivateKeyCodec.fieldsEqual</c> decides on, read from this key under its
	/// own monitor. The index and the usages remaining are both taken from the BDS state a
	/// signature replaces, so they are read in one block; the four arrays are final and are never
	/// written after construction, so the references are as good as the values.
	/// </summary>
	private XmssPrivateKeyCodec.Fields Fields() {
		lock (this) {
			return new XmssPrivateKeyCodec.Fields(@params.TreeDigestOID, this.Index, this.UsagesRemaining, publicSeed, root, secretKeySeed, secretKeyPRF);
		}
	}

	/// <summary>
	/// This key's traversal state, encoded, beside the index it is the state for - the pair
	/// <c>toByteArray()</c> writes out and the pair equals() ends on.
	/// </summary>
	/// <remarks>
	/// This is where the two families genuinely differ: the type each holds decides which
	/// <c>XMSSEngine.getEncodedBDSState</c> it reaches, a BDS against a BDSStateMap, and which of
	/// the two messages a failure to encode carries. <c>XMSSPrivateKeyCodec.State</c> says what
	/// the pair is for and why both families carry the index in it.
	/// </remarks>
	private XmssPrivateKeyCodec.State State() {
		lock (this) {
			try {
				return new XmssPrivateKeyCodec.State(this.Index, XmssEngine.GetEncodedBDSState(bdsState, publicSeed));
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalStateException("error encoding BDS state", e);
			}
		}
	}

	/// <summary>
	/// The fields that do not move as this key signs, hashed as
	/// <c>XMSSPrivateKeyCodec.hashCode</c> hashes them: the tree digest, the root and the public
	/// seed.
	/// </summary>
	public override int GetHashCode() {
		return XmssPrivateKeyCodec.HashCode(@params.TreeDigestOID, root, publicSeed);
	}

	/// <summary>
	/// Destroy this key, zeroizing the secret key material it holds: the seed the WOTS+ secret
	/// keys are derived from, the PRF key that randomizes message digests, and the WOTS+ secret
	/// key its BDS traversal state retains for the leaf it last processed.
	/// </summary>
	/// <remarks>
	/// The public seed, the root, the index and the traversal state's tree nodes are retained -
	/// none of them is secret. After destruction <see cref="XmssPrivateKeyParameters.IsDestroyed"/> returns true and
	/// <see cref="XmssPrivateKeyParameters.SecretKeySeed"/>, <see cref="XmssPrivateKeyParameters.SecretKeyPRF"/>, <see cref="XmssPrivateKeyParameters.GetEncoded"/>,
	/// <see cref="XmssPrivateKeyParameters.GetNextKey"/> and <see cref="XmssPrivateKeyParameters.ExtractKeyShard"/> throw
	/// <c>IllegalStateException</c>; a signature attempt fails before the index is advanced.
	/// Keys previously split off this one hold their own copies of the seeds and are unaffected.
	/// </remarks>
	public void Destroy() {
		lock (this) {
			if (!destroyed) {
				destroyed = true;
				Arrays.Clear(secretKeySeed);
				Arrays.Clear(secretKeyPRF);
				XmssEngine.ClearSecrets(bdsState);
			}
		}
	}

	public bool IsDestroyed() {
		return destroyed;
	}

	private byte[] CloneWithCheck(byte[] fieldValue) {
		byte[] rv = Arrays.Clone(fieldValue);
		// clone first, check second: a destroy() that lands in between has set the flag before
		// it clears the array, so a stale copy is never handed out.
		CheckDestroyed();
		return rv;
	}

	private void CheckDestroyed() {
		if (destroyed) {
			throw new System.InvalidOperationException("key destroyed");
		}
	}
}
