namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>WOTS+.</summary>
internal sealed partial class WotsPlus {
	/// <summary>
	/// The length RFC 8391 sec. 4.1.2 fixes PRF's second argument at - the 32 bytes of an
	/// <see cref="XmssAddress"/> encoding, and the width <c>expandSecretKeySeed</c> writes an index
	/// in, or copies an address in after SEED, depending on how the key derives its chains' keys.
	/// </summary>
	private const int PRF_INDEX_SIZE = 32;

	/// <summary>WOTS+ parameters.</summary>
	private readonly WotsPlusParameters @params;

	/// <summary>Randomization functions.</summary>
	private readonly KeyedHashFunctions khf;

	/// <summary>
	/// The secret the one-time key's chains are derived from: the key's own seed PRF(SK_SEED, ADRS)
	/// for a key of BC 1.87 and earlier, SK_SEED itself for an SP 800-208 one - see
	/// <c>importSecretKey</c>.
	/// </summary>
	private readonly byte[] secretKeySeed;

	/// <summary>WOTS+ public seed.</summary>
	private readonly byte[] publicSeed;

	/// <summary>
	/// Constructs a new WOTS+ one-time signature system based on the given WOTS+
	/// parameters.
	/// </summary>
	/// <param name="params">Parameters for WOTSPlus object.</param>
	internal WotsPlus(WotsPlusParameters @params) {
		this.@params = @params;
		int n = @params.GetTreeDigestSize();
		khf = new KeyedHashFunctions(@params.GetTreeDigest(), n, @params.GetHashPrefixSize());
		secretKeySeed = new byte[n];
		publicSeed = new byte[n];
	}

	/// <summary>Import keys to WOTS+ instance.</summary>
	/// <param name="secretKeySeed">Secret key seed.</param>
	/// <param name="publicSeed">Public seed.</param>
	internal void ImportKeys(byte[] secretKeySeed, byte[] publicSeed) {
		int n = @params.GetTreeDigestSize();
		// through the shared check rather than a copy of its message: a20b761bc3 put the one
		// implementation behind XMSSUtil for the specific reason that six copies of it had already
		// drifted into saying two different things about the same mistake, and these two were a
		// plain string literal duplicate of what that check says - findable by grepping the
		// message, but not by looking for the callers of the check that owns it. The size half of
		// it, without the allocate-when-absent branch: an absent seed here is not an optional
		// field left to be filled in, and taking the allocation would import an all-zero one-time
		// key rather than say so.
		XmssUtil.ValidateSize(secretKeySeed, n, "secretKeySeed");
		XmssUtil.ValidateSize(publicSeed, n, "publicSeed");
		// copy in rather than take the caller's arrays by reference: a caller that keeps its own
		// array could otherwise still change this instance's key material after importing it, and
		// the seeds arrive from a key object that goes on holding them. The destinations are
		// allocated once, in the constructor, and the lengths have just been checked against n, so
		// this costs nothing on the per-leaf walk that calls this for every one-time key in a tree.
		JavaSystem.Arraycopy(secretKeySeed, 0, this.secretKeySeed, 0, this.secretKeySeed.Length);
		JavaSystem.Arraycopy(publicSeed, 0, this.publicSeed, 0, this.publicSeed.Length);
	}

	/// <summary>
	/// Zeroize the WOTS+ secret key imported last. The array cleared is this instance's own - the
	/// constructor allocates it and <c>importKeys</c> copies into it - so this reaches no
	/// caller-owned data whatever the caller does with the seed it passed. Called when the private
	/// key whose traversal state owns this instance is destroyed; the instance is not usable
	/// afterwards without a fresh import.
	/// </summary>
	internal void ClearSecretKeySeed() {
		Arrays.Clear(secretKeySeed);
	}

	/// <summary>Creates a signature for the n-byte messageDigest.</summary>
	/// <param name="messageDigest">Digest to sign.</param>
	/// <param name="address">
	/// the 32-byte encoding of the OTS hash address this one-time key is at.
	///                       The caller owns it and has set the OTS address word, which is what
	///                       names the key; the loop below writes the chain address word of it and
	///                       <c>chain</c> the two after that.
	/// </param>
	/// <returns>
	/// the len n-byte blocks of the signature, a fresh array of fresh blocks that the
	///         caller takes over.
	/// </returns>
	internal byte[][] Sign(byte[] messageDigest, byte[] address) {
		List<int?> baseWMessage = BaseWMessageWithChecksum(messageDigest);
		/* create signature */
		int n = @params.GetTreeDigestSize();
		byte[][] signature = new byte[@params.GetLen()][];
		// the caller's encoding serves the len chains, the loop below stepping the one word they
		// differ in; chain() writes the other two as it goes and says there why that does not
		// carry between chains. One set of working buffers serves them on the same terms: the
		// input the chain's secret key is derived from, the chain's starting secret key, and the
		// pair chain() steps over. Every one of them is written before it is read on each chain,
		// and none of them is what chain() returns - see there and expandSecretKeySeed below.
		byte[] keyInput = NewKeyInput();
		byte[] startHash = new byte[n];
		byte[] key = new byte[n];
		byte[] tmpMasked = new byte[n];
		for (int i = 0; i < @params.GetLen(); i++) {
			Pack.IntToBigEndian(i, address, XmssAddress.CHAIN_ADDRESS_OFFSET);
			ExpandSecretKeySeed(i, address, keyInput, startHash);
			signature[i] = Chain(startHash, 0, baseWMessage.Get(i).Value, address, key, tmpMasked);
		}
		return signature;
	}

	/// <summary>Calculates a public key based on digest and signature.</summary>
	/// <param name="messageDigest">The digest that was signed.</param>
	/// <param name="signature">
	/// the len n-byte blocks of the signature on that digest, which this
	///                       method reads and never writes.
	/// </param>
	/// <param name="address">
	/// the 32-byte encoding of the OTS hash address the signing key was at;
	///                       written as in <c>sign</c>.
	/// </param>
	/// <returns>WOTS+ public key derived from digest and signature.</returns>
	internal WotsPlusPublicKeyParameters GetPublicKeyFromSignature(byte[] messageDigest, byte[][] signature, byte[] address) {
		List<int?> baseWMessage = BaseWMessageWithChecksum(messageDigest);
		//
		// The signature's blocks are chained from where they lie rather than out of a copy of
		// the whole signature. The carrier this used to take deep-copied all len of them on the
		// way out, and that copy had been made inside the loop only to index one block out, which
		// made a verification len^2 block copies where it needs none: 4489 for the SHA-256
		// parameter sets, 17161 for SHA-512, and that again for every layer of a hypertree on the
		// XMSS^MT side. Nothing escapes by reading them in place: chain() only reads the starting
		// value it is given and returns an array of its own however many steps it takes - see
		// that method.
		//
		int n = @params.GetTreeDigestSize();
		byte[][] publicKey = new byte[@params.GetLen()][];
		// the caller's encoding serves the len chains, the loop below stepping the one word they
		// differ in; chain() writes the other two as it goes and says there why that does not
		// carry between chains. One pair of working buffers for chain() to step over serves all
		// len of them likewise.
		byte[] key = new byte[n];
		byte[] tmpMasked = new byte[n];
		for (int i = 0; i < @params.GetLen(); i++) {
			Pack.IntToBigEndian(i, address, XmssAddress.CHAIN_ADDRESS_OFFSET);
			publicKey[i] = Chain(signature[i], baseWMessage.Get(i).Value, WotsPlusParameters.WINTERNITZ_PARAMETER - 1 - baseWMessage.Get(i).Value, address, key, tmpMasked);
		}
		return new WotsPlusPublicKeyParameters(publicKey);
	}

	/// <summary>Computes an iteration of F on an n-byte input using outputs of PRF.</summary>
	/// <param name="startHash">
	/// Starting point. Read and never written, and never handed back, so the
	///                       caller may reuse one buffer for it across the chains of a key.
	/// </param>
	/// <param name="startIndex">Start index.</param>
	/// <param name="steps">Steps to take.</param>
	/// <param name="address">
	/// the 32-byte encoding of this chain's OTS hash address. The caller owns
	///                       it and has set the chain address word; this method writes the hash
	///                       address and key-and-mask words of it as it steps.
	/// </param>
	/// <param name="key">
	/// an n-byte working buffer the caller owns. Written and read within a
	///                       step, meaningless between calls.
	/// </param>
	/// <param name="tmpMasked">
	/// a second n-byte working buffer on the same terms. It must be neither
	///                       <c>key</c> nor <c>startHash</c>.
	/// </param>
	/// <returns>
	/// a freshly allocated n-byte array holding the value obtained by iterating F for steps
	/// times on input startHash, using the outputs of PRF.
	/// </returns>
	private byte[] Chain(byte[] startHash, int startIndex, int steps, byte[] address, byte[] key, byte[] tmpMasked) {
		int n = @params.GetTreeDigestSize();
		if (startHash.Length != n) {
			throw new System.ArgumentException("startHash needs to be " + n + "bytes");
		}
		if ((startIndex + steps) > WotsPlusParameters.WINTERNITZ_PARAMETER - 1) {
			throw new System.ArgumentException("max chain length must not be greater than w");
		}
		//
		// Iteratively, over one encoding of the address and one buffer per value a step produces.
		//
		// The two words a chain step moves are the hash address and the key-and-mask, PRF reads the
		// address as the 32 bytes it is, and nothing here reads the incoming values of either word -
		// withHashAddress() overwrote both at every step - so what the recursion expressed as two
		// rebuilt addresses and two fresh toByteArray() copies per step is three int writes into one
		// encoding. That encoding is now the caller's, taken once for the len chains of a key rather
		// than once per chain, and this method writes into it: the caller sets the chain address
		// before each call, and the two words below are written at the top of every step, so what a
		// previous chain left in them is overwritten before anything is hashed. The steps == 0
		// return above writes nothing into it at all, which is the same statement the other way
		// round - it hashes nothing either. Chained from the front rather than unwound from the
		// back, which is the same sequence of hash addresses - startIndex, then upwards - in the
		// same order.
		//
		// Of the three n-byte results a step produces, two are working values and one is the
		// answer. The two are the caller's arrays, one pair for the len chains of a key rather
		// than a pair per chain, because nothing in either survives the step that writes it: PRF
		// fills all n bytes of key, and fills all n of tmpMasked before xorTo folds tmp into it,
		// so whatever the previous step - or the previous chain, or the previous call - left in
		// them is gone before it is read. The bitmask is thereby produced straight into the array
		// it is masked in, where xorTo turns it into the masked value.
		//
		// out is this method's own and is what it returns, one array per call: the caller collects
		// the len returns in a byte[][] that is handed on as a signature, or becomes a
		// WOTSPlusPublicKeyParameters, as it stands, so one shared across a key's chains would
		// leave every entry holding the last chain's value. Within the chain it is reused - F's
		// result goes into out, which the next step reads as tmp and folds into tmpMasked before F
		// writes out again, so out's previous contents are dead by the time they are overwritten,
		// and that reuse rests on this rather than on how coreDigest orders its own work.
		//
		// A zero-step chain copies startHash into out rather than handing startHash itself back.
		// That is what lets a caller reuse one startHash buffer across the len chains as well: the
		// return is then an array this method has just made whatever steps is, so no caller has to
		// know that at one particular digit value its buffer would instead escape into a signature
		// or a public key. It costs the allocation that expandSecretKeySeed used to make for that
		// same chain, and it is the only case in which anything is copied here.
		//
		byte[] @out = new byte[n];
		if (steps == 0) {
			JavaSystem.Arraycopy(startHash, 0, @out, 0, n);
			return @out;
		}
		byte[] tmp = startHash;
		for (int i = 0; i != steps; i++) {
			Pack.IntToBigEndian(startIndex + i, address, XmssAddress.HASH_ADDRESS_OFFSET);
			Pack.IntToBigEndian(0, address, XmssAddress.KEY_AND_MASK_OFFSET);
			khf.PRF(publicSeed, address, key);
			Pack.IntToBigEndian(1, address, XmssAddress.KEY_AND_MASK_OFFSET);
			khf.PRF(publicSeed, address, tmpMasked);
			Bytes.XorTo(n, tmp, tmpMasked);
			khf.F(key, tmpMasked, @out);
			tmp = @out;
		}
		return @out;
	}

	/// <summary>
	/// The len = len1 + len2 base-w digits WOTS+ signs: the digest's own len1 digits followed by
	/// the len2 digits of their checksum (RFC 8391 sec. 3.1.1 algorithm 1, steps 1-3). Signing and
	/// public-key recovery both need exactly this sequence - one to sign it, the other to verify
	/// against it - so it is derived once here rather than in each caller.
	/// </summary>
	private List<int?> BaseWMessageWithChecksum(byte[] messageDigest) {
		List<int?> baseWMessage = ConvertToBaseW(messageDigest, WotsPlusParameters.WINTERNITZ_PARAMETER, @params.GetLen1());
		/* create checksum */
		int checksum = 0;
		for (int i = 0; i < @params.GetLen1(); i++) {
			checksum += WotsPlusParameters.WINTERNITZ_PARAMETER - 1 - baseWMessage.Get(i).Value;
		}
		checksum <<= (8 - ((@params.GetLen2() * XmssUtil.Log2(WotsPlusParameters.WINTERNITZ_PARAMETER)) % 8));
		int len2Bytes = (int)JavaMath.Ceil((double)(@params.GetLen2() * XmssUtil.Log2(WotsPlusParameters.WINTERNITZ_PARAMETER)) / 8);
		List<int?> baseWChecksum = ConvertToBaseW(XmssUtil.ToBytesBigEndian(checksum, len2Bytes), WotsPlusParameters.WINTERNITZ_PARAMETER, @params.GetLen2());
		/* msg || checksum */
		baseWMessage.AddAll(baseWChecksum);
		return baseWMessage;
	}

	/// <summary>Obtain base w values from Input.</summary>
	/// <param name="messageDigest">Input data.</param>
	/// <param name="w">Base.</param>
	/// <param name="outLength">Length of output.</param>
	/// <returns>outLength-length list of base w integers.</returns>
	private List<int?> ConvertToBaseW(byte[] messageDigest, int w, int outLength) {
		if (w != 4 && w != 16) {
			throw new System.ArgumentException("w needs to be 4 or 16");
		}
		int logW = XmssUtil.Log2(w);
		if (outLength > ((8 * messageDigest.Length) / logW)) {
			throw new System.ArgumentException("outLength too big");
		}
		ArrayList<int?> res = new ArrayList<int?>();
		for (int i = 0; i < messageDigest.Length; i++) {
			for (int j = 8 - logW; j >= 0; j -= logW) {
				res.Add(((sbyte)messageDigest[i] >> j) & (w - 1));
				if (res.Size() == outLength) {
					return res;
				}
			}
		}
		return res;
	}

	/// <summary>
	/// Import the one-time key at an OTS hash address of the XMSS key whose secret seed is
	/// <c>secretSeed</c>, along with the public seed - the key <c>sign</c> and
	/// <c>getPublicKey</c> then work with.
	/// </summary>
	/// <param name="secretSeed">
	/// the XMSS private key's secret seed, SK_SEED of RFC 8391 sec. 4.1.3 (S_XMSS of
	///                   SP 800-208 sec. 6.2).
	/// </param>
	/// <param name="address">
	/// the 32-byte encoding of the OTS hash address this one-time key is at. The
	///                   caller owns it and has set the OTS address word; only that, the layer
	///                   address and the tree address name the key, and this method clears the
	///                   three words below them in place - see below.
	/// </param>
	/// <param name="publicSeed">the XMSS key's public seed, SEED.</param>
	/// <remarks>
	/// <para>
	/// How a one-time key's len secret values are derived is the one thing about a key that its
	/// public key and signatures do not show, and keys of BC 1.87 and earlier do it differently from
	/// SP 800-208, so this goes by <c>WOTSPlusParameters.hasLegacyKeyDerivation()</c>:
	/// </para>
	/// <list type="bullet">
	/// <item><description>BC 1.87 and earlier: the key is reduced to a seed of its own, PRF(SK_SEED, ADRS) with ADRS's
	/// chain address, hash address and key-and-mask zero, and the secret value of chain i is
	/// PRF(that seed, toByte(i, 32)). This instance holds the key's seed.</description></item>
	/// <item><description>SP 800-208 sec. 6.2 (Algorithm 10'): the secret value of chain i is
	/// PRFkeygen(SK_SEED, SEED || ADRS), ADRS with its chain address i and its hash address and
	/// key-and-mask zero - what the XMSS reference implementation computes, for every parameter set.
	/// There is no per-key seed in between, so this instance holds SK_SEED, and each chain's value is
	/// derived under the address sign() or getPublicKey() is given: every caller passes the same
	/// encoding to it as to this.</description></item>
	/// </list>
	/// </remarks>
	internal void ImportSecretKey(byte[] secretSeed, byte[] address, byte[] publicSeed) {
		// The address a key is derived under is the caller's with its chain address, hash address
		// and key-and-mask cleared, so the zeros go into the caller's encoding where the address
		// would otherwise be rebuilt without them. That the three are cleared rather than assumed
		// absent is what lets one encoding serve a whole leaf walk: getPublicKey() and sign() below
		// leave the last chain's chain address, hash address and key-and-mask in the encoding they
		// are handed, and the next leaf's one-time key is derived from that same encoding.
		Pack.IntToBigEndian(0, address, XmssAddress.CHAIN_ADDRESS_OFFSET);
		Pack.IntToBigEndian(0, address, XmssAddress.HASH_ADDRESS_OFFSET);
		Pack.IntToBigEndian(0, address, XmssAddress.KEY_AND_MASK_OFFSET);
		if (@params.HasLegacyKeyDerivation()) {
			ImportKeys(khf.PRF(secretSeed, address), publicSeed);
		}
		else {
			ImportKeys(secretSeed, publicSeed);
		}
	}

	/// <summary>
	/// The working buffer <c>expandSecretKeySeed</c> derives a chain's secret value from, one per
	/// sign() or getPublicKey() call: toByte(i, 32) for a key of BC 1.87 and earlier, SEED || ADRS for
	/// an SP 800-208 one, with SEED written once here since it is the same for every chain.
	/// </summary>
	private byte[] NewKeyInput() {
		if (@params.HasLegacyKeyDerivation()) {
			return new byte[PRF_INDEX_SIZE];
		}
		int n = @params.GetTreeDigestSize();
		byte[] keyInput = new byte[n + PRF_INDEX_SIZE];
		JavaSystem.Arraycopy(publicSeed, 0, keyInput, 0, n);
		return keyInput;
	}

	/// <summary>
	/// Derive the secret value of chain index of the imported one-time key; see
	/// <c>importSecretKey</c> for the two derivations.
	/// </summary>
	/// <param name="index">Index.</param>
	/// <param name="address">
	/// the one-time key's address, its chain address word set to index; read and
	///                 never written.
	/// </param>
	/// <param name="keyInput">
	/// a buffer from <c>newKeyInput()</c>, which this writes the rest of the
	///                 derivation's input into. Every chain writes the same bytes of it, so one
	///                 buffer serves every index of a key.
	/// </param>
	/// <param name="out">an n-byte buffer the secret value is written into.</param>
	private void ExpandSecretKeySeed(int index, byte[] address, byte[] keyInput, byte[] @out) {
		if (index < 0 || index >= @params.GetLen()) {
			throw new System.ArgumentException("index out of bounds");
		}
		if (@params.HasLegacyKeyDerivation()) {
			// toByte(index, 32) of RFC 8391 sec. 2.4, written in place rather than into an array
			// allocated per chain. This is the same encoding XMSSUtil.toBytesBigEndian(index, 32)
			// built - the low eight bytes of the value at the end of a 32-byte array, the other 24
			// left zero - and index is non-negative and below len, so the top four of those eight
			// are zero as well.
			Pack.LongToBigEndian_Low(index, keyInput, PRF_INDEX_SIZE - 8, 8);
			khf.PRF(secretKeySeed, keyInput, @out);
		}
		else {
			// SEED || ADRS, ADRS with chain address index and hash address and key-and-mask zero.
			// The caller's encoding carries the chain address already, but its other two words hold
			// what the previous chain's steps left there, so it is copied in and all three are set.
			int n = @params.GetTreeDigestSize();
			JavaSystem.Arraycopy(address, 0, keyInput, n, PRF_INDEX_SIZE);
			Pack.IntToBigEndian(index, keyInput, n + XmssAddress.CHAIN_ADDRESS_OFFSET);
			Pack.IntToBigEndian(0, keyInput, n + XmssAddress.HASH_ADDRESS_OFFSET);
			Pack.IntToBigEndian(0, keyInput, n + XmssAddress.KEY_AND_MASK_OFFSET);
			khf.PRFkeygen(secretKeySeed, keyInput, @out);
		}
	}

	/// <summary>Getter parameters.</summary>
	/// <returns>params.</returns>
	internal WotsPlusParameters GetParams() {
		return @params;
	}

	/// <summary>Getter keyed hash functions.</summary>
	/// <returns>keyed hash functions.</returns>
	internal KeyedHashFunctions GetKhf() {
		return khf;
	}

	/// <summary>This instance's public seed, by reference rather than through a defensive copy.</summary>
	/// <returns>public seed.</returns>
	/// <remarks>
	/// The convention a clone here would be keeping is that a key or an IV is copied as it crosses
	/// the library's boundary, and importKeys() above still copies in for exactly that reason. This
	/// does not cross it: WOTSPlus is package-private, so no code outside
	/// org.bouncycastle.crypto.signers.xmss can name the type, let alone call this, and the one
	/// caller in the package - XMSSNodeUtil.randomizeHash - passes what it gets to PRF as a key and
	/// does nothing else with it. The copy this replaces was made once per interior node of every
	/// tree walked, 68607 of them in an h=10 key generation.
	/// </remarks>
	internal byte[] GetPublicSeed() {
		return publicSeed;
	}

	/// <summary>
	/// Calculates a new public key based on the state of secretKeySeed,
	/// publicSeed and the address given.
	/// </summary>
	/// <param name="address">
	/// the 32-byte encoding of the OTS hash address this one-time key is at; written
	///                as in <c>sign</c>.
	/// </param>
	/// <returns>WOTS+ public key.</returns>
	internal WotsPlusPublicKeyParameters GetPublicKey(byte[] address) {
		int n = @params.GetTreeDigestSize();
		byte[][] publicKey = new byte[@params.GetLen()][];
		/* derive public key from secretKeySeed */
		// the caller's encoding serves the len chains, the loop below stepping the one word they
		// differ in; chain() writes the other two as it goes and says there why that does not
		// carry between chains. One set of working buffers serves them, as in sign() above - four
		// arrays for a leaf's whole public key rather than four per chain of it. This is the tree
		// walk's inner loop:
		// an h = 10 SHA-256 key generation takes 68608 chains over 1024 leaves, and had been
		// allocating the index, the starting secret key and chain's pair for every one of them.
		byte[] keyInput = NewKeyInput();
		byte[] startHash = new byte[n];
		byte[] key = new byte[n];
		byte[] tmpMasked = new byte[n];
		for (int i = 0; i < @params.GetLen(); i++) {
			Pack.IntToBigEndian(i, address, XmssAddress.CHAIN_ADDRESS_OFFSET);
			ExpandSecretKeySeed(i, address, keyInput, startHash);
			publicKey[i] = Chain(startHash, 0, WotsPlusParameters.WINTERNITZ_PARAMETER - 1, address, key, tmpMasked);
		}
		return new WotsPlusPublicKeyParameters(publicKey);
	}
}
