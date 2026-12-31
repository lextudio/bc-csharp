namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BdsStateMap = Org.BouncyCastle.Crypto.Signers.Xmss.BdsStateMap;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;
using XmssEngine = Org.BouncyCastle.Crypto.Signers.Xmss.XmssEngine;

/// <summary>XMSS^MT Private Key.</summary>
public sealed partial class XmssmtPrivateKeyParameters : XmssmtKeyParameters, IEncodable, Destroyable {
	private readonly XmssmtParameters @params;

	private readonly byte[] secretKeySeed;

	private readonly byte[] secretKeyPRF;

	private readonly byte[] publicSeed;

	private readonly byte[] root;

	private long index;

	private volatile BdsStateMap bdsState;

	private volatile bool destroyed;

	private XmssmtPrivateKeyParameters(XmssmtPrivateKeyParameters.Builder builder) : base(true, builder.@params.GetTreeDigest()) {
		int n = builder.@params.GetTreeDigestSize();
		byte[] privateKey = builder.privateKey;
		if (privateKey != null) {
			/* import */
			int totalHeight = builder.@params.GetHeight();
			XmssPrivateKeyCodec codec = XmssPrivateKeyCodec.Decode(privateKey, XmssPrivateKeyCodec.MtIndexSize(totalHeight), totalHeight, n);
			index = codec.GetIndex();
			secretKeySeed = codec.GetSecretKeySeed();
			secretKeyPRF = codec.GetSecretKeyPRF();
			publicSeed = codec.GetPublicSeed();
			root = codec.GetRoot();
			byte[] bdsStateBinary = codec.GetBDSState();
			try {
				BdsStateMap bdsImport = XmssEngine.GetBDSStateMapFromEncoding(bdsStateBinary, publicSeed);
				// a state map written before the maximum index was recorded marks it with a value
				// no state map can carry, having no tree height of its own to resolve it against;
				// here the parameter set is known
				long stateMaxIndex = (bdsImport.MaxIndex < 0) ? (1L << totalHeight) - 1 : bdsImport.MaxIndex;
				// the stored state map says how the key's trees were built, as on the XMSS side: a
				// key whose map does not record that it was generated the SP 800-208 way was
				// written by BC 1.87 and earlier and goes on deriving and hashing the way they did
				@params = builder.@params.WithLegacy(XmssEngine.IsLegacy(bdsImport));
				// the WOTS+ parameters are not part of what was serialized, so the digest goes back
				// on - in the same copy that carries the maximum index, which used to be a second
				// one taken afterwards because copying a state before naming its digest threw
				// the single-tree parameters off this key's own parameter set. The builder used
				// to carry them in a field of its own, assigned by withPrivateKey from exactly this
				// expression and guarded above by a null check that nothing could reach - the field
				// is written where the branch is chosen, so being inside the branch is already the
				// proof it was written.
				XmssParameters xmss = @params.XMSSParameters;
				bdsState = bdsImport.WithMaxIndex(stateMaxIndex, xmss.TreeDigestOID, xmss.TreeDigestSize);
				bdsState.Validate(@params, index);
				bdsState.ValidateRoot(@params, root);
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
			XmssmtParameters keyParams = (builder.bdsState != null) ? builder.@params.WithLegacy(XmssEngine.IsLegacy(builder.bdsState)) : builder.@params;
			index = builder.index;
			byte[] tmpSecretKeySeed = builder.secretKeySeed;
			secretKeySeed = XmssEngine.ValidateOrAllocate(tmpSecretKeySeed, n, "secretKeySeed");
			byte[] tmpSecretKeyPRF = builder.secretKeyPRF;
			secretKeyPRF = XmssEngine.ValidateOrAllocate(tmpSecretKeyPRF, n, "secretKeyPRF");
			byte[] tmpPublicSeed = builder.publicSeed;
			publicSeed = XmssEngine.ValidateOrAllocate(tmpPublicSeed, n, "publicSeed");
			byte[] tmpRoot = builder.root;
			root = XmssEngine.ValidateOrAllocate(tmpRoot, n, "root");
			BdsStateMap tmpBDSState = builder.bdsState;
			if (tmpBDSState != null) {
				bdsState = tmpBDSState;
			}
			else {
				// built from its seeds alone, and so with no record of how it was generated: the
				// root says, as on the XMSS side. The root is the top layer's, which a state map
				// built up to an index may not hold yet, so it is computed on its own.
				if (!keyParams.HasLegacyKeyDerivation() && !Arrays.AreAllZeroes(root, 0, root.Length) && !Arrays.AreEqual(XmssEngine.GetRootFromSeeds(keyParams, publicSeed, secretKeySeed), root)) {
					XmssmtParameters legacyParams = keyParams.WithLegacy(true);
					if (Arrays.AreEqual(XmssEngine.GetRootFromSeeds(legacyParams, publicSeed, secretKeySeed), root)) {
						keyParams = legacyParams;
					}
				}
				bdsState = XmssEngine.CreateBDSStateMap(keyParams, tmpPublicSeed, tmpSecretKeySeed, builder.index);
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
					bdsState.ValidateRoot(@params, builder.root);
				}
			}
			catch (System.InvalidOperationException e) {
				throw Exceptions.IllegalArgumentException(e.Message, e);
			}
		}
	}

	public byte[] GetEncoded() {
		lock (this) {
			return ToByteArray();
		}
	}

	public partial class Builder {
		/* mandatory */
		internal readonly XmssmtParameters @params;

		/* optional */
		internal long index = 0L;

		internal long maxIndex = -1L;

		internal byte[] secretKeySeed = null;

		internal byte[] secretKeyPRF = null;

		internal byte[] publicSeed = null;

		internal byte[] root = null;

		internal BdsStateMap bdsState = null;

		internal byte[] privateKey = null;

		public Builder(XmssmtParameters @params) {
			if (@params == null) {
				throw new System.ArgumentNullException(null, "params == null");
			}
			this.@params = @params;
		}

		public virtual XmssmtPrivateKeyParameters.Builder WithIndex(long val) {
			index = val;
			return this;
		}

		public virtual XmssmtPrivateKeyParameters.Builder WithMaxIndex(long val) {
			maxIndex = val;
			return this;
		}

		public virtual XmssmtPrivateKeyParameters.Builder WithSecretKeySeed(byte[] val) {
			secretKeySeed = Arrays.Clone(val);
			return this;
		}

		public virtual XmssmtPrivateKeyParameters.Builder WithSecretKeyPRF(byte[] val) {
			secretKeyPRF = Arrays.Clone(val);
			return this;
		}

		public virtual XmssmtPrivateKeyParameters.Builder WithPublicSeed(byte[] val) {
			publicSeed = Arrays.Clone(val);
			return this;
		}

		public virtual XmssmtPrivateKeyParameters.Builder WithRoot(byte[] val) {
			root = Arrays.Clone(val);
			return this;
		}

		public virtual XmssmtPrivateKeyParameters.Builder WithBDSState(BdsStateMap val) {
			//
			// Copy, do not adopt. Rolling the key replaces its state map rather than advancing the
			// one it holds, but signing still installs subtree states into that map as it descends
			// the layers, so a caller that keeps the map it passed - or passes one it took off
			// another key with getBDSState() - leaves two keys reading authentication paths out of
			// one map while each sits at its own index. The XMSS side copies for a narrower reason
			// of its own, given on its withBDSState: no layer states are installed into a single
			// BDS, but a signature still marks it.
			//
			// The copy names this key's tree digest, as the XMSS side's does. A state map's WOTS+
			// parameters are not part of what it is serialized as, so one that has just been
			// decoded carries none until a digest is named, and copying it any other way used to
			// be a NullPointerException out of the BDS copy constructor - an ordering this class
			// required of every caller and enforced on none. Naming it here also means a state map
			// installed in a key is always one this key's own parameter set built the WOTS+
			// parameters for, rather than whatever the caller had named them with.
			//
			bdsState = val.WithMaxIndex(MaxIndexFor(val), @params.GetTreeDigestOID(), @params.GetTreeDigestSize());
			return this;
		}

		/// <summary>
		/// As <see cref="XmssmtPrivateKeyParameters.Builder.WithBDSState"/>, for a state map the caller has just built and
		/// shares with nothing: it is adopted rather than copied a second time.
		/// </summary>
		/// <remarks>
		/// <para>
		/// Package private, and deliberately: the copy the public setter makes is what stops a
		/// caller keeping the map it handed over, and a way of asking the key to adopt one is the
		/// same defect offered as an option. The callers that can use this are the ones inside the
		/// class, where the map being handed over was built by the expression handing it over and
		/// is provably shared with nothing. Key generation and the two key decode factories build
		/// an exclusive map too, but they are in other packages and so go on paying for the copy -
		/// once per key pair and once per key read, against a shard that can be taken once per
		/// signature.
		/// </para><para>
		/// The maximum index arrives with the map rather than being resolved here the way the
		/// public setter resolves a legacy one: a caller that built the map built it with the
		/// maximum index it is to have.
		/// </para>
		/// </remarks>
		internal virtual XmssmtPrivateKeyParameters.Builder WithOwnedBDSState(BdsStateMap val) {
			bdsState = val;
			return this;
		}

		/// <summary>
		/// The maximum index a state map handed to this builder should end up with: its own, or -
		/// for one written before the maximum index was recorded, which marks itself with a
		/// negative value it cannot resolve for itself - the last leaf of the key's own tree.
		/// </summary>
		internal long MaxIndexFor(BdsStateMap val) {
			return (val.MaxIndex < 0) ? (1L << @params.GetHeight()) - 1 : val.MaxIndex;
		}

		public virtual XmssmtPrivateKeyParameters.Builder WithPrivateKey(byte[] privateKeyVal) {
			privateKey = Arrays.Clone(privateKeyVal);
			return this;
		}

		public virtual XmssmtPrivateKeyParameters Build() {
			if (!((privateKey != null) || (publicSeed != null && secretKeySeed != null))) {
				throw new System.InvalidOperationException("publicSeed or secretKeySeed is null");
			}
			return new XmssmtPrivateKeyParameters(this);
		}
	}

	/// <remarks>Deprecated. use getEncoded() - this method will become private.</remarks>
	public byte[] ToByteArray() {
		lock (this) {
			CheckDestroyed();
			// the two records of the position are about to be written out beside each other, and a
			// stored key that disagrees with itself is refused on the way back in, so say so here
			// rather than persisting one that cannot be read
			bdsState.ValidateIndex(@params, index);
			XmssPrivateKeyCodec.State state = State();
			return XmssPrivateKeyCodec.Encode(state.GetIndex(), XmssPrivateKeyCodec.MtIndexSize(@params.GetHeight()), secretKeySeed, secretKeyPRF, publicSeed, root, state.GetEncoded());
		}
	}

	public long GetIndex() {
		return index;
	}

	public long GetUsagesRemaining() {
		lock (this) {
			return this.bdsState.MaxIndex - this.GetIndex() + 1;
		}
	}

	public byte[] GetSecretKeySeed() {
		return CloneWithCheck(secretKeySeed);
	}

	public byte[] GetSecretKeyPRF() {
		return CloneWithCheck(secretKeyPRF);
	}

	public byte[] GetPublicSeed() {
		return Arrays.Clone(publicSeed);
	}

	public byte[] GetRoot() {
		return Arrays.Clone(root);
	}

	public BdsStateMap GetBDSState() {
		return bdsState;
	}

	public XmssmtParameters GetParameters() {
		return @params;
	}

	public XmssmtPrivateKeyParameters GetNextKey() {
		lock (this) {
			return this.ExtractKeyShard(1);
		}
	}

	public XmssmtPrivateKeyParameters RollKey() {
		lock (this) {
			CheckDestroyed();
			if (this.GetIndex() < bdsState.MaxIndex) {
				// the advanced state comes back rather than being applied to the one held, so the
				// index and the state move together: nothing is assigned unless the walk completed,
				// where advancing in place left a state part way to the next leaf under an index
				// that had not moved. XMSSPrivateKeyParameters.rollKey does the same with its BDS.
				bdsState = XmssEngine.GetNextBDSStateMap(bdsState, @params, index, publicSeed, secretKeySeed);
				index = index + 1;
			}
			else {
				index = bdsState.MaxIndex + 1;
				bdsState = new BdsStateMap(@params, bdsState.MaxIndex);
			}
			//
			// The key's position is recorded twice - here and in each layer's traversal state - and
			// the two are carried by separate statements, so nothing but the author of those
			// statements holds them together. The constructor compares them, which covers a key
			// arriving desynchronised; this covers one going that way while it is held, so a roll
			// that advanced one record and not the other is refused here rather than surfacing as
			// a one-time key signing twice. It is the walk down the layers and d integer
			// comparisons, not the structural check the constructor also runs.
			//
			bdsState.ValidateIndex(@params, index);
			return this;
		}
	}

	/// <summary>Return a key that can be used usageCount times.</summary>
	/// <param name="usageCount">the number of usages the key should have.</param>
	/// <returns>a key based on the current key that can be used usageCount times.</returns>
	/// <remarks>Note: this will use the range [index...index + usageCount) for the current key.</remarks>
	public XmssmtPrivateKeyParameters ExtractKeyShard(int usageCount) {
		lock (this) {
			CheckDestroyed();
			// as XMSSPrivateKeyParameters.extractKeyShard: both refusals through the one check,
			// and inside the monitor because the count is this key's.
			XmssEngine.ValidateShardSize(usageCount, GetUsagesRemaining());
			/* prepare authentication path for next leaf */
			XmssmtPrivateKeyParameters keyParams = (new XmssmtPrivateKeyParameters.Builder(@params)).WithSecretKeySeed(secretKeySeed).WithSecretKeyPRF(secretKeyPRF).WithPublicSeed(publicSeed).WithRoot(root).WithIndex(GetIndex()).WithOwnedBDSState(new BdsStateMap(this.bdsState, GetIndex() + usageCount - 1)).Build();
			for (int i = 0; i != usageCount; i++) {
				this.RollKey();
			}
			return keyParams;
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
	/// <c>fieldsEqual</c> and <c>stateEqual</c> compare them. <c>XMSSPrivateKeyParameters</c>
	/// held a line for line copy of all of it. What is left here is a snapshot per key and the two
	/// calls over them, joined with <c>&amp;&amp;</c> because what the fields decide is whether the state
	/// is compared at all - the codec says why the short circuit goes there and nowhere inside.
	/// </para><para>
	/// The comparison belongs on this class rather than on the provider key that wraps it because
	/// every part of it does: the monitor a signature is taken under is this object's, the fields
	/// are this object's, and a caller reaching in through the accessors gets a clone of each array
	/// and no way to hold any two of them still. <c>HSSPrivateKeyParameters</c> does the same for
	/// the other stateful family in this package, leaving <c>BCLMSPrivateKey.equals()</c> a single
	/// delegating line, and <c>BCXMSSMTPrivateKey</c> is now that line as well. It carries the
	/// tree digest a second time, as the OID it was constructed with, and no longer compares it:
	/// that OID is <c>params.getTreeDigestOID()</c> at every route a key is built by - generation,
	/// a PKCS#8 round trip, extractKeyShard, and the key a signature hands back - so the first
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
		XmssmtPrivateKeyParameters that = (XmssmtPrivateKeyParameters)o;
		return XmssPrivateKeyCodec.FieldsEqual(this.Fields(), that.Fields()) && XmssPrivateKeyCodec.StateEqual(this.State(), that.State());
	}

	/// <summary>
	/// The values <c>XMSSPrivateKeyCodec.fieldsEqual</c> decides on, read from this key under its
	/// own monitor. The index and the usages remaining are both taken from state a signature
	/// replaces - the index field and the state map beside it - so they are read in one block; the
	/// four arrays are final and are never written after construction, so the references are as
	/// good as the values.
	/// </summary>
	private XmssPrivateKeyCodec.Fields Fields() {
		lock (this) {
			return new XmssPrivateKeyCodec.Fields(@params.GetTreeDigestOID(), this.GetIndex(), this.GetUsagesRemaining(), publicSeed, root, secretKeySeed, secretKeyPRF);
		}
	}

	/// <summary>
	/// This key's traversal state, encoded, beside the index it is the state for - the pair
	/// <c>toByteArray()</c> writes out and the pair equals() ends on.
	/// </summary>
	/// <remarks>
	/// This is where the two families genuinely differ: the type each holds decides which
	/// <c>XMSSEngine.getEncodedBDSState</c> it reaches, a BDSStateMap against a BDS, and which of
	/// the two messages a failure to encode carries. <c>XMSSPrivateKeyCodec.State</c> says what
	/// the pair is for and why this family is the one that needs the index in it.
	/// </remarks>
	private XmssPrivateKeyCodec.State State() {
		lock (this) {
			try {
				return new XmssPrivateKeyCodec.State(this.index, XmssEngine.GetEncodedBDSState(bdsState, publicSeed));
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalStateException("error encoding BDS state map", e);
			}
		}
	}

	/// <summary>
	/// The fields that do not move as this key signs, hashed as
	/// <c>XMSSPrivateKeyCodec.hashCode</c> hashes them: the tree digest, the root and the public
	/// seed.
	/// </summary>
	public override int GetHashCode() {
		return XmssPrivateKeyCodec.HashCode(@params.GetTreeDigestOID(), root, publicSeed);
	}

	/// <summary>
	/// Destroy this key, zeroizing the secret key material it holds: the seed the WOTS+ secret
	/// keys are derived from, the PRF key that randomizes message digests, and the WOTS+ secret
	/// keys the per-layer BDS traversal states retain for the leaves they last processed.
	/// </summary>
	/// <remarks>
	/// The public seed, the root, the index and the traversal states' tree nodes are retained -
	/// none of them is secret. After destruction <see cref="XmssmtPrivateKeyParameters.IsDestroyed"/> returns true and
	/// <see cref="XmssmtPrivateKeyParameters.GetSecretKeySeed"/>, <see cref="XmssmtPrivateKeyParameters.GetSecretKeyPRF"/>, <see cref="XmssmtPrivateKeyParameters.GetEncoded"/>,
	/// <see cref="XmssmtPrivateKeyParameters.GetNextKey"/> and <see cref="XmssmtPrivateKeyParameters.ExtractKeyShard"/> throw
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
