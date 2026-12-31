namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using Integers = Org.BouncyCastle.Utilities.Integers;
using XmssParameters = Org.BouncyCastle.Crypto.Parameters.XmssParameters;
using XmssmtParameters = Org.BouncyCastle.Crypto.Parameters.XmssmtParameters;

/// <summary>The per-layer BDS traversal states of one XMSS^MT key, keyed by layer.</summary>
/// <remarks>
/// <para>
/// Every read and every write of the map below is taken on this object's own monitor, and one fact
/// is behind all of them: <c>XMSSMTPrivateKeyParameters.getBDSState()</c> hands this object out
/// live, and a signature descends the layers installing the states it builds lazily into the map it
/// is signing with. An insertion rebalances the <c>TreeMap</c> underneath, so anything walking or
/// looking up outside the monitor reads a tree part way through being restructured - a
/// <c>ConcurrentModificationException</c> at best, and at worst a lookup that answers with a null
/// or with another layer's state. Holding the monitor for the whole of an operation, rather than
/// once per lookup, is also what makes an answer coherent rather than merely intact: the signer
/// holds this same monitor for its whole descent, so what an operation here sees is every layer
/// from before that signature or every layer from after it, never a mixture.
/// </para><para>
/// What each method does with that is on the method. None of them repeats this.
/// </para>
/// </remarks>
public partial class BdsStateMap {
	private readonly Map<int?, Bds> bdsState = new TreeMap<int?, Bds>();

	private long maxIndex;

	/// <summary>
	/// Whether the trees this map's states walk belong to a key generated the SP 800-208 way rather
	/// than one BC 1.87 and earlier generated; the map's own copy of what each <see cref="Bds"/> records, so
	/// that a map with no layer states in it says it too. Transient for the reason the BDS field is.
	/// </summary>
	private bool sp800208;

	/// <summary>
	/// An empty state map of a key BC 1.87 and earlier generated - one that only such a key will take.
	/// The key classes use <see cref="BdsStateMap"/>.
	/// </summary>
	public BdsStateMap(long maxIndex) : this(maxIndex, false) {
	}

	/// <summary>An empty state map for a key of this parameter set, recording whether it is a legacy one.</summary>
	public BdsStateMap(XmssmtParameters @params, long maxIndex) : this(maxIndex, !@params.HasLegacyKeyDerivation()) {
	}

	internal BdsStateMap(long maxIndex, bool sp800208) {
		this.maxIndex = maxIndex;
		this.sp800208 = sp800208;
	}

	/// <summary>
	/// Copy the states of another map, on that map's own monitor for the whole walk - which is what
	/// makes this safe to run against a map a key is signing with, for the reason on the class.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Each layer is copied rather than shared, and the copy is not incidental. A <c>BDS</c> is
	/// filled at construction and never written afterwards - the block above <c>BDS</c>'s getLive
	/// accessors says so, and advancing a layer builds its successor and <c>put</c>s it here - with
	/// one exception: <c>markUsed()</c> writes the used mark in place. This constructor has two
	/// callers, <c>getNextState</c> and <c>XMSSMTPrivateKeyParameters.extractKeyShard</c>, and it
	/// is the second that leaves two live keys holding maps built from one map. A shared layer zero
	/// would be those two keys sharing one record of whether the one-time key at that leaf has been
	/// spent - the mark one of them made becoming the refusal the other gets, and the mark it did
	/// not make becoming the refusal it does not get, which is the direction RFC 8391 sec. 1.1 is
	/// about. Only layer zero is ever marked, so sharing the layers above it would be safe as
	/// <c>markUsed()</c> is written today; that is a fact about that method rather than about this
	/// one, and it would buy the copy on <c>getNextState</c>'s roll path alone.
	/// </para><para>
	/// The two key builders' <c>withBDSState</c> leave two live keys the same way and reach the
	/// same guarantee, but not through here: they go through <see cref="BdsStateMap.WithMaxIndex"/>, which builds an
	/// empty map and fills it a layer at a time out of <see cref="Bds.WithWOTSDigest"/>, itself a copy.
	/// So there are two ways a state map is copied per layer in this package rather than one, and a
	/// change to the copying here covers neither builder.
	/// </para>
	/// </remarks>
	public BdsStateMap(BdsStateMap stateMap, long maxIndex) {
		lock (stateMap) {
			for (Iterator<int?> it = stateMap.bdsState.KeySet().Iterator(); it.HasNext(); ) {
				int? key = (int?)it.Next();
				bdsState.Put(key, new Bds(stateMap.bdsState.Get(key)));
			}
		}
		this.maxIndex = maxIndex;
		this.sp800208 = stateMap.sp800208;
	}

	public BdsStateMap(XmssmtParameters @params, long globalIndex, byte[] publicSeed, byte[] secretKeySeed) : this(@params, (1L << @params.GetHeight()) - 1) {
		for (long index = 0; index < globalIndex; index++) {
			UpdateState(@params, index, publicSeed, secretKeySeed);
		}
	}

	public virtual long MaxIndex {
		get {
			return maxIndex;
		}
	}

	/// <summary>
	/// Zeroize the secret material retained by every layer's state; see <c>BDS.clearSecrets()</c>.
	/// On this object's monitor, as every other traversal of the map below is.
	/// </summary>
	internal virtual void ClearSecrets() {
		lock (this) {
			for (Iterator<Bds> it = bdsState.Values().Iterator(); it.HasNext(); ) {
				it.Next().ClearSecrets();
			}
		}
	}

	/// <summary>
	/// The traversal state for the leaf after <c>globalIndex</c>, as a new state map: the one this
	/// is called on is left where it is. This is the multi-tree counterpart of
	/// <c>BDS.getNextState(byte[], byte[], byte[])</c>, and advancing by replacement rather
	/// than in place is what lets the owning key move its index and its state as one - see
	/// <see cref="XmssEngine.GetNextBDSStateMap"/>.
	/// </summary>
	internal virtual BdsStateMap GetNextState(XmssmtParameters @params, long globalIndex, byte[] publicSeed, byte[] secretKeySeed) {
		BdsStateMap next = new BdsStateMap(this, maxIndex);
		next.UpdateState(@params, globalIndex, publicSeed, secretKeySeed);
		return next;
	}

	/// <summary>
	/// Advance this state map in place. Package-private, and for a map that is not yet anyone's: the
	/// constructor building a state up to an index, and the copy <c>getNextState</c> has just
	/// taken. The state a key holds is advanced by being replaced, never through here.
	/// </summary>
	/// <remarks>
	/// That both callers hand it a map nobody else can see is what makes the monitor unnecessary
	/// here, not a reason to reach past it: the layers are read and written through this object's
	/// own accessors, the way layer zero below already was and every other method here is, so the
	/// one thing that would have to change for this to matter - a third caller, or one of these two
	/// publishing its map earlier - does not also have to be noticed here. The layer loop used to
	/// name the field directly, three lines under a layer zero that did not, which read as a
	/// distinction being drawn rather than as the accident it was.
	/// </remarks>
	internal virtual void UpdateState(XmssmtParameters @params, long globalIndex, byte[] publicSeed, byte[] secretKeySeed) {
		XmssParameters xmssParams = @params.XMSSParameters;
		int xmssHeight = xmssParams.Height;
		//
		// set up state for next signature
		//
		long indexTree = XmssUtil.GetTreeIndex(globalIndex, xmssHeight);
		int indexLeaf = XmssUtil.GetLeafIndex(globalIndex, xmssHeight);
		byte[] otsAddress = XmssAddress.OtsHashAddress(0, indexTree, indexLeaf);
		/* prepare authentication path for next leaf */
		if (indexLeaf < ((1 << xmssHeight) - 1)) {
			if (this.Get(0) == null || indexLeaf == 0) {
				this.Put(0, new Bds(xmssParams, publicSeed, secretKeySeed, otsAddress));
			}
			this.Update(0, publicSeed, secretKeySeed, otsAddress);
		}
		/* loop over remaining layers */
		for (int layer = 1; layer < @params.Layers; layer++) {
			/* get root of layer - 1 */
			indexLeaf = XmssUtil.GetLeafIndex(indexTree, xmssHeight);
			indexTree = XmssUtil.GetTreeIndex(indexTree, xmssHeight);
			/* adjust addresses */
			otsAddress = XmssAddress.OtsHashAddress(layer, indexTree, indexLeaf);
			/* prepare authentication path for next leaf */
			if (this.Get(layer) == null || XmssUtil.IsNewBDSInitNeeded(globalIndex, xmssHeight, layer)) {
				this.Put(layer, new Bds(xmssParams, publicSeed, secretKeySeed, otsAddress));
			}
			if (indexLeaf < ((1 << xmssHeight) - 1) && XmssUtil.IsNewAuthenticationPathNeeded(globalIndex, xmssHeight, layer)) {
				this.Update(layer, publicSeed, secretKeySeed, otsAddress);
			}
		}
	}

	internal virtual bool IsEmpty() {
		lock (this) {
			return bdsState.IsEmpty();
		}
	}

	internal virtual bool IsLegacy() {
		return !sp800208;
	}

	/// <summary>
	/// The layer to state mapping, as a snapshot rather than the map itself: the encoder walks what
	/// it is given, and the map this is taken from can be one a key is signing with.
	/// </summary>
	internal virtual Map<int?, Bds> GetStateMap() {
		lock (this) {
			return new TreeMap<int?, Bds>(bdsState);
		}
	}

	public virtual void Validate(XmssmtParameters @params) {
		lock (this) {
			long maxIndexLimit = (1L << @params.GetHeight()) - 1;
			XmssParameters xmssParams = @params.XMSSParameters;
			// whether the key is a legacy one as well, for a map with no layers to say it: see
			// BDS.validate(XMSSParameters), which asks each layer the same of itself below
			if (maxIndex < 0 || maxIndex > maxIndexLimit || bdsState.Size() > @params.Layers || sp800208 == xmssParams.HasLegacyKeyDerivation()) {
				throw new System.InvalidOperationException("BDS state map does not match XMSSMT parameters");
			}
			for (Iterator<int?> it = bdsState.KeySet().Iterator(); it.HasNext(); ) {
				int? layer = it.Next();
				if (layer.IntValue() < 0 || layer.IntValue() >= @params.Layers) {
					throw new System.InvalidOperationException("BDS state map has invalid layer");
				}
				Bds state = bdsState.Get(layer);
				if (state == null) {
					throw new System.InvalidOperationException("BDS state map has null state");
				}
				state.Validate(xmssParams);
			}
		}
	}

	/// <summary>
	/// Confirm the top layer's root is the one the enclosing private key declares - the top tree's
	/// root is the public root. A layer with no state yet is built lazily at signing time and so is
	/// not compared (github #2414).
	/// </summary>
	/// <param name="params">the parameters of the enclosing key.</param>
	/// <param name="expectedRoot">the root the private key declares.</param>
	public virtual void ValidateRoot(XmssmtParameters @params, byte[] expectedRoot) {
		// on this map's own monitor, as every other read of bdsState here is: this is the check
		// that decides whether a key is built around the map at all, so a lookup answering with a
		// null or with another layer's state is what would decide it. The comparison is kept
		// inside, as validate(XMSSMTParameters) keeps its own, so the state compared is the state
		// found.
		lock (this) {
			Bds top = bdsState.Get(Integers.ValueOf(@params.Layers - 1));
			if (top != null) {
				top.ValidateRoot(expectedRoot);
			}
		}
	}

	/// <summary>
	/// Validate as validate(XMSSMTParameters) and additionally tie each layer's traversal state to
	/// the enclosing private key's index. RFC 8391 sec. 1.1 requires each one-time key to be used
	/// once, and the global index and the per-layer BDS states are two records of the same position,
	/// so a stored key whose index has been rolled back while its state stayed advanced - a partial
	/// write, a restore from backup, a buggy storage layer - is detectable and must be refused: it
	/// would otherwise sign a second message under a one-time key already used, and the signature
	/// would verify. The XMSS side has done this since its own state was tied to its index; this is
	/// the multi-tree counterpart.
	/// </summary>
	/// <param name="params">the parameters of the enclosing key.</param>
	/// <param name="globalIndex">the index the enclosing key declares.</param>
	public virtual void Validate(XmssmtParameters @params, long globalIndex) {
		Validate(@params);
		ValidateIndex(@params, globalIndex);
	}

	/// <summary>
	/// The index half of validate(XMSSMTParameters, long) on its own: tie each layer's traversal
	/// state to the index its enclosing key declares, without re-walking the structure of every
	/// state.
	/// </summary>
	/// <param name="params">the parameters of the enclosing key.</param>
	/// <param name="globalIndex">the index the enclosing key declares.</param>
	/// <remarks>
	/// Separate because the two halves answer at different times. The structure of a state can only
	/// be wrong on the way in, so the constructor is where it is checked; the index pair can go
	/// wrong every time the key moves, because the two records are advanced by two statements and
	/// only the author of those statements keeps them together. So this half runs on every roll and
	/// before every encoding, where the full check would be re-walking authentication paths, stacks
	/// and tree hashes once per signature to learn nothing new.
	/// </remarks>
	public virtual void ValidateIndex(XmssmtParameters @params, long globalIndex) {
		// On this map's own monitor, for the whole walk, as validate(XMSSMTParameters) and
		// getStateMap() beside it are - taking it once per layer instead, which is what a bare
		// get(layer) does, would let a signature land in the middle and leave this comparing some
		// layers from before it against others from after it, reporting on a state map no instant
		// produced. Every caller in this tree arrives already holding the enclosing key's monitor,
		// which the signer holds for a whole descent, so none of them can reach that; it is a fact
		// about today's callers rather than about this method, which is public and hands its answer
		// to whoever asks.
		lock (this) {
			int xmssHeight = @params.XMSSParameters.Height;
			int lastLeaf = (1 << xmssHeight) - 1;
			long treeIndex = globalIndex;
			for (int layer = 0; layer < @params.Layers; layer++) {
				// the same walk down the layers the signer and updateState perform
				int expectedLeaf = XmssUtil.GetLeafIndex(treeIndex, xmssHeight);
				treeIndex = XmssUtil.GetTreeIndex(treeIndex, xmssHeight);
				Bds state = bdsState.Get(Integers.ValueOf(layer));
				if (state == null) {
					// a layer's state is built lazily, on the first signature that needs it
					continue;
				}
				//
				// At a leaf index of 0 the layer has just moved into a new subtree and its state has
				// not been advanced into it: updateState skips the advance on the last leaf of a
				// subtree and the signer rebuilds the state when it next signs there, so the
				// carried-over final index of the previous subtree is legitimate at that one
				// position. Every other position must agree exactly. Enumerating every index of the
				// h=4/d=2, h=6/d=2, h=6/d=3, h=9/d=3 and h=8/d=4 parameter sets produces no other
				// divergence.
				//
				int actual = state.Index;
				bool ok = (expectedLeaf == 0) ? (actual == 0 || actual == lastLeaf) : (actual == expectedLeaf);
				if (!ok) {
					throw new System.InvalidOperationException("BDS state has wrong index for layer " + layer + ": expected " + expectedLeaf + " but state is at " + actual);
				}
			}
		}
	}

	public virtual Bds Get(int index) {
		lock (this) {
			return bdsState.Get(Integers.ValueOf(index));
		}
	}

	/// <summary>Record that the one-time key this state is sitting on has signed, as the XMSS path does.</summary>
	/// <remarks>
	/// <para>
	/// Only the layer zero state is marked. Its leaf signs the message digest, so it is the one
	/// one-time key a second signature must never reuse - the leaves above it sign the root of the
	/// subtree below, which does not change while that subtree is being signed through, so those
	/// layers legitimately produce the same signature again and are not used up by it.
	/// </para><para>
	/// The mark is written inside this object's monitor, not merely the lookup that finds the state
	/// carrying it. <c>BDS.used</c> is a plain field, and this and <c>isUsed()</c> are the only
	/// mutation a published state map undergoes after construction, so a mark left by a holder that
	/// reached the map through <c>getBDSState()</c> on another thread would otherwise have no
	/// happens-before with the gate that reads it - and that gate is the RFC 8391 sec. 1.1 reuse
	/// refusal. Every caller in this tree also holds the owning key's monitor, which supplies the
	/// ordering; taking this one means the guarantee comes from the class rather than from them.
	/// </para>
	/// </remarks>
	internal virtual void MarkUsed() {
		lock (this) {
			Bds layerZero = Get(0);
			// the state is put in place before the signature is built, but the signature can fail
			// before that happens and this runs from the finally that covers it
			if (layerZero != null) {
				layerZero.MarkUsed();
			}
		}
	}

	/// <summary>
	/// Whether the layer zero state is sitting on a one-time key it has already signed with, the
	/// record <c>markUsed()</c> leaves. Read by <see cref="XmssEngine.GenerateMTSignature"/> before it
	/// commits to an existing layer zero state; a state map whose layer zero is absent has nothing
	/// to answer for, since the signer builds that layer fresh.
	/// </summary>
	/// <remarks>
	/// On this object's monitor, for the reason <c>markUsed()</c> gives: it is the read half of
	/// the same field.
	/// </remarks>
	internal virtual bool IsUsed() {
		lock (this) {
			Bds layerZero = Get(0);
			return layerZero != null && layerZero.IsUsed();
		}
	}

	internal virtual Bds Update(int index, byte[] publicSeed, byte[] secretKeySeed, byte[] otsAddress) {
		lock (this) {
			return bdsState.Put(Integers.ValueOf(index), bdsState.Get(Integers.ValueOf(index)).GetNextState(publicSeed, secretKeySeed, otsAddress));
		}
	}

	internal virtual void Put(int index, Bds bds) {
		lock (this) {
			bdsState.Put(Integers.ValueOf(index), bds);
		}
	}

	public virtual BdsStateMap WithWOTSDigest(DerObjectIdentifier digestName) {
		return WithWOTSDigest(digestName, -1);
	}

	public virtual BdsStateMap WithWOTSDigest(DerObjectIdentifier digestName, int digestSize) {
		return WithMaxIndex(this.maxIndex, digestName, digestSize);
	}

	/// <summary>
	/// As <see cref="BdsStateMap.WithWOTSDigest"/>, and with a maximum index of the
	/// caller's rather than this map's - the state map counterpart of
	/// <see cref="Bds.WithMaxIndex"/>, and what
	/// <c>XMSSMTPrivateKeyParameters.Builder.withBDSState</c> copies a state map with, so that a
	/// state installed in a key is always one whose WOTS+ parameters the key's own parameter set
	/// named. Only the map's own maximum index is the caller's: each layer keeps the one its
	/// subtree fixes, as it does through every other copy of a state map.
	/// </summary>
	/// <param name="maxIndex">the maximum index the copy is to carry.</param>
	/// <param name="digestName">the tree digest of the key the copy belongs to.</param>
	/// <param name="digestSize">its output length in bytes, where the digest does not fix one.</param>
	/// <remarks>
	/// The two used to have to be done one after the other, and in one order, because copying a
	/// state that had not been given its digest yet was a NullPointerException; they can be done in
	/// either order now, and this does them in one pass rather than either.
	/// </remarks>
	public virtual BdsStateMap WithMaxIndex(long maxIndex, DerObjectIdentifier digestName, int digestSize) {
		BdsStateMap newStateMap = new BdsStateMap(maxIndex, sp800208);
		lock (this) {
			for (Iterator<int?> keys = bdsState.KeySet().Iterator(); keys.HasNext(); ) {
				int? key = keys.Next();
				newStateMap.bdsState.Put(key, bdsState.Get(key).WithWOTSDigest(digestName, digestSize));
			}
		}
		return newStateMap;
	}
}
