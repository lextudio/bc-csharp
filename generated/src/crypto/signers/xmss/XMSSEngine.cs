namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ExhaustedPrivateKeyException = Org.BouncyCastle.Crypto.ExhaustedPrivateKeyException;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using Properties = Org.BouncyCastle.Utilities.Properties;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using XmssParameters = Org.BouncyCastle.Crypto.Parameters.XmssParameters;
using XmssPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.XmssPrivateKeyParameters;
using XmssPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.XmssPublicKeyParameters;
using XmssmtParameters = Org.BouncyCastle.Crypto.Parameters.XmssmtParameters;
using XmssmtPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.XmssmtPrivateKeyParameters;
using XmssmtPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.XmssmtPublicKeyParameters;

/// <summary>
/// The XMSS and XMSS^MT (RFC 8391) operations the key parameter classes, the key pair generators and
/// the signers are built on: key pair generation, signature generation and verification, the WOTS+
/// and OID parameter derivations, and the handful of encoding helpers the key classes need.
/// </summary>
/// <remarks>
/// This is the only public class of the package besides the two opaque BDS traversal-state types
/// (<see cref="Bds"/> and <see cref="BdsStateMap"/>, which an XMSS / XMSS^MT private key carries as a field and
/// so cannot be package-private). Everything else here - WOTS+, the hash addressing scheme, the
/// keyed hash functions, the tree arithmetic and the signature structures - is implementation
/// detail, and no compatibility is promised for it.
/// </remarks>
public sealed partial class XmssEngine {
	private XmssEngine() {
	}

	/// <summary>The OID of a digest by its algorithm name, for the tree digest of an XMSS parameter set.</summary>
	public static DerObjectIdentifier GetDigestOID(string name) {
		return DigestUtil.GetDigestOID(name);
	}

	/// <summary>The algorithm name of a tree digest OID.</summary>
	public static string GetDigestName(DerObjectIdentifier oid) {
		return DigestUtil.GetDigestName(oid);
	}

	/// <summary>The output size in bytes of a tree digest, the security parameter n.</summary>
	public static int GetDigestSize(DerObjectIdentifier oid) {
		return DigestUtil.GetDigest(oid).GetDigestSize();
	}

	/// <summary>
	/// A tree digest by its OID. Note the SP 800-208 SHAKE256/192 and SHAKE256/256 parameter sets
	/// name id-shake256-len, which no other algorithm in this package uses.
	/// </summary>
	public static IDigest GetDigest(DerObjectIdentifier oid) {
		return DigestUtil.GetDigest(oid);
	}

	/// <summary>
	/// The number of n-byte elements in a WOTS+ key or signature, len = len1 + len2 (RFC 8391
	/// sec. 3.1.1). Rejects a tree digest and security parameter that are not a registered WOTS+
	/// combination, which is where an unusable XMSS parameter set is caught.
	/// </summary>
	public static int GetWOTSPlusLen(DerObjectIdentifier treeDigestOID, int digestSize) {
		return (new WotsPlusParameters(treeDigestOID, digestSize)).GetLen();
	}

	/// <summary>
	/// The RFC 8391 sec. 5.3 XMSS parameter-set identifier for this combination, or 0 when the
	/// combination is not one of the registered sets.
	/// </summary>
	public static int LookupXMSSOid(string treeDigest, int digestSize, int winternitzParameter, int len, int height) {
		DefaultXmssOid oid = DefaultXmssOid.Lookup(treeDigest, digestSize, winternitzParameter, len, height);
		return (oid != null) ? oid.GetOid() : 0;
	}

	/// <summary>
	/// The RFC 8391 sec. 5.4 XMSS^MT parameter-set identifier for this combination, or 0 when the
	/// combination is not one of the registered sets.
	/// </summary>
	public static int LookupXMSSMTOid(string treeDigest, int digestSize, int winternitzParameter, int len, int height, int layers) {
		DefaultXmssmtOid oid = DefaultXmssmtOid.Lookup(treeDigest, digestSize, winternitzParameter, len, height, layers);
		return (oid != null) ? oid.GetOid() : 0;
	}

	/// <summary>Generate an XMSS key pair (RFC 8391 sec. 4.1.7).</summary>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if <c>params</c> are those of a key BC 1.87 and earlier
	/// generated: see <see cref="XmssParameters.HasLegacyKeyDerivation"/>.
	/// </remarks>
	public static AsymmetricCipherKeyPair GenerateKeyPair(XmssParameters @params, SecureRandom prng) {
		CheckNotLegacy(@params.HasLegacyKeyDerivation());
		int n = @params.TreeDigestSize;
		byte[] secretKeySeed = new byte[n];
		prng.NextBytes(secretKeySeed);
		byte[] secretKeyPRF = new byte[n];
		prng.NextBytes(secretKeyPRF);
		byte[] publicSeed = new byte[n];
		prng.NextBytes(publicSeed);
		Bds bdsState = new Bds(@params, publicSeed, secretKeySeed, XmssAddress.OtsHashAddress(0, 0L, 0));
		byte[] root = bdsState.GetRoot().GetValue();
		XmssPrivateKeyParameters privateKey = (new XmssPrivateKeyParameters.Builder(@params)).WithSecretKeySeed(secretKeySeed).WithSecretKeyPRF(secretKeyPRF).WithPublicSeed(publicSeed).WithRoot(root).WithBDSState(bdsState).Build();
		XmssPublicKeyParameters publicKey = (new XmssPublicKeyParameters.Builder(@params)).WithRoot(root).WithPublicSeed(publicSeed).Build();
		return new AsymmetricCipherKeyPair(publicKey, privateKey);
	}

	/// <summary>Generate an XMSS^MT key pair (RFC 8391 sec. 4.2.5).</summary>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if <c>params</c> are those of a key BC 1.87 and earlier
	/// generated: see <see cref="XmssmtParameters.HasLegacyKeyDerivation"/>.
	/// </remarks>
	public static AsymmetricCipherKeyPair GenerateMTKeyPair(XmssmtParameters @params, SecureRandom prng) {
		CheckNotLegacy(@params.HasLegacyKeyDerivation());
		XmssParameters xmssParams = @params.XMSSParameters;
		int n = @params.GetTreeDigestSize();
		byte[] secretKeySeed = new byte[n];
		prng.NextBytes(secretKeySeed);
		byte[] secretKeyPRF = new byte[n];
		prng.NextBytes(secretKeyPRF);
		byte[] publicSeed = new byte[n];
		prng.NextBytes(publicSeed);
		BdsStateMap bdsState = new BdsStateMap(@params, (1L << @params.GetHeight()) - 1);
		/* get root */
		int rootLayerIndex = @params.Layers - 1;
		byte[] otsAddress = XmssAddress.OtsHashAddress(rootLayerIndex, 0L, 0);
		/* store BDS instance of root xmss instance */
		Bds bdsRoot = new Bds(xmssParams, publicSeed, secretKeySeed, otsAddress);
		byte[] root = bdsRoot.GetRoot().GetValue();
		bdsState.Put(rootLayerIndex, bdsRoot);
		/* set XMSS^MT root / create public key */
		XmssmtPrivateKeyParameters privateKey = (new XmssmtPrivateKeyParameters.Builder(@params)).WithSecretKeySeed(secretKeySeed).WithSecretKeyPRF(secretKeyPRF).WithPublicSeed(publicSeed).WithRoot(root).WithBDSState(bdsState).Build();
		XmssmtPublicKeyParameters publicKey = (new XmssmtPublicKeyParameters.Builder(@params)).WithRoot(root).WithPublicSeed(publicSeed).Build();
		return new AsymmetricCipherKeyPair(publicKey, privateKey);
	}

	/// <summary>
	/// Whether the key's BDS traversal state has been initialised, i.e. whether it can sign. A key
	/// decoded from an encoding that carried no traversal state has none.
	/// </summary>
	/// <remarks>
	/// This and the XMSS^MT overload below are the only place the question is asked. What counts as
	/// no state differs between the two families - a lone BDS with no authentication path, a state
	/// map with no layers in it - and the signature methods below had a copy of the answer for
	/// their own family inlined beside the copy the signers were already calling, so widening what
	/// counts would have had to be applied to a public helper and to two private call sites that
	/// did not go through it.
	/// </remarks>
	public static bool HasTraversalState(XmssPrivateKeyParameters privateKey) {
		return !privateKey.BDSState.IsAuthenticationPathEmpty();
	}

	/// <summary>Whether the key's BDS traversal state has been initialised, i.e. whether it can sign.</summary>
	public static bool HasTraversalState(XmssmtPrivateKeyParameters privateKey) {
		return !privateKey.GetBDSState().IsEmpty();
	}

	/// <summary>
	/// Generate an XMSS signature over <c>message</c> and advance the key's traversal state
	/// (RFC 8391 sec. 4.1.9).
	/// </summary>
	/// <remarks>
	/// The key is held locked across the whole check, sign and advance sequence. RFC 8391 sec. 1.1
	/// requires each one-time key to be used exactly once, and this method both reads the index and
	/// rolls the key past it: two threads entering with the same key and nothing serializing them
	/// sign different messages under the same one-time key, and a WOTS+ key used twice discloses
	/// enough of itself to forge. The key's own accessors are individually synchronized, which does
	/// not make the compound sequence atomic, so the lock is taken here rather than left to the
	/// caller - this is a public entry point and cannot assume one. <c>XMSSSigner</c> holds the
	/// same monitor and Java monitors are reentrant, so that path is unchanged; LMS takes the
	/// equivalent lock inside the key itself.
	/// </remarks>
	public static byte[] GenerateSignature(XmssPrivateKeyParameters privateKey, byte[] message) {
		lock (privateKey) {
			return DoGenerateSignature(privateKey, message);
		}
	}

	private static byte[] DoGenerateSignature(XmssPrivateKeyParameters privateKey, byte[] message) {
		XmssParameters @params = privateKey.GetParameters();
		WotsPlus wotsPlus = NewWOTSPlus(@params);
		KeyedHashFunctions khf = wotsPlus.GetKhf();
		if (privateKey.UsagesRemaining <= 0) {
			throw new ExhaustedPrivateKeyException("no usages of private key remaining");
		}
		if (!HasTraversalState(privateKey)) {
			throw new System.InvalidOperationException("not initialized");
		}
		//
		// the read side of the markUsed() below, which until now nothing performed: a state that
		// has signed is replaced by the rollKey() beside it, so a key still holding a marked one
		// did not come from this engine - it was captured from a live key through getBDSState()
		// before the signature that spent it, or restored from an encoding written that way, and
		// both put the key back on an index it has already used. RFC 8391 sec. 1.1 makes signing
		// there a private key compromise, so it is refused here rather than reported by the
		// signature. Ahead of the try, as the two checks above are: a refused signature must not
		// reach the finally that rolls the key.
		//
		if (privateKey.BDSState.IsUsed()) {
			throw new System.InvalidOperationException("one time key at index " + privateKey.Index + " has already signed");
		}
		//
		// and here for the same reason. The secret material the try reads is zeroized, so the
		// signature would fail part way through it and reach the finally, where markUsed() would
		// mark a state no signature used and rollKey() would refuse the destroyed key in its turn -
		// replacing the exception the try raised with its own.
		//
		if (privateKey.IsDestroyed()) {
			throw new System.InvalidOperationException("key destroyed");
		}
		try {
			int index = privateKey.Index;
			/* create (randomized keyed) messageDigest of message */
			byte[] random = khf.PRF(privateKey.SecretKeyPRF, XmssUtil.ToBytesBigEndian(index, 32));
			byte[] concatenated = HMsgKey(random, privateKey.GetRoot(), index, @params.TreeDigestSize);
			byte[] messageDigest = khf.HMsg(concatenated, message);
			/* create signature for messageDigest */
			byte[] otsAddress = XmssAddress.OtsHashAddress(0, 0L, index);
			byte[][] wotsPlusSignature = WotsSign(wotsPlus, privateKey.SecretKeySeed, privateKey.GetPublicSeed(), messageDigest, otsAddress);
			return (new XmssSignature.Builder(@params)).WithIndex(index).WithRandom(random).WithWOTSPlusSignature(wotsPlusSignature).WithAuthPath(privateKey.BDSState.GetAuthenticationPath()).Build().ToByteArray();
		}
		finally {
			privateKey.BDSState.MarkUsed();
			privateKey.RollKey();
		}
	}

	/// <summary>
	/// Verify an XMSS signature (RFC 8391 sec. 4.1.10). A signature that will not decode at all is
	/// reported as a failed verification rather than raised, per the JCA contract the signers above
	/// this present. An absent one is not the same thing: there are no bytes to decode, so a null
	/// signature is the caller's mistake and is raised.
	/// </summary>
	public static bool VerifySignature(XmssPublicKeyParameters publicKey, byte[] message, byte[] signature) {
		XmssParameters @params = publicKey.GetParameters();
		return VerifySignature(publicKey, message, signature, @params.HasLegacyHashPrefix()) || (RetryLegacyN24(@params) && VerifySignature(publicKey, message, signature, true));
	}

	private static bool VerifySignature(XmssPublicKeyParameters publicKey, byte[] message, byte[] signature, bool legacyPrefix) {
		// ahead of the decode below, whose catch would otherwise fold a missing argument into the
		// same false a malformed one gets: the builder reads the array's length to check it against
		// the size these parameters fix, and the NullPointerException that dereference raises is
		// indistinguishable there from what a bad encoding raises
		if (signature == null) {
			throw new System.ArgumentNullException(null, "signature == null");
		}
		XmssParameters @params = publicKey.GetParameters();
		WotsPlus wotsPlus = NewVerifierWOTSPlus(@params, legacyPrefix);
		KeyedHashFunctions khf = wotsPlus.GetKhf();
		XmssSignature sig;
		try {
			sig = (new XmssSignature.Builder(@params)).WithSignature(signature).Build();
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			// malformed/truncated signature: do not propagate ArrayIndexOutOfBoundsException
			// (short header) or IllegalArgumentException (wrong length)
			return false;
		}
		int index = sig.GetIndex();
		/* reinitialize WOTS+ object */
		wotsPlus.ImportKeys(new byte[@params.TreeDigestSize], publicKey.GetPublicSeed());
		// read once. A verification wants the root twice - as the middle of the H_msg key, and as
		// what the root climbed out of the signature is compared against - and getRoot() hands out
		// a clone each time, so the second call was a second n-byte copy of a field written at
		// construction and never after. Reading it once is also what makes the two uses provably
		// the same bytes rather than two reads that happen not to be able to differ.
		byte[] root = publicKey.GetRoot();
		/* create message digest */
		byte[] concatenated = HMsgKey(sig.GetRandom(), root, index, @params.TreeDigestSize);
		byte[] messageDigest = khf.HMsg(concatenated, message);
		int xmssHeight = @params.Height;
		int indexLeaf = XmssUtil.GetLeafIndex(index, xmssHeight);
		/* get root from signature */
		byte[] otsAddress = XmssAddress.OtsHashAddress(0, 0L, index);
		XmssNode rootNodeFromSignature = XmssVerifierUtil.GetRootNodeFromSignature(wotsPlus, xmssHeight, messageDigest, sig, otsAddress, indexLeaf);
		return Arrays.ConstantTimeAreEqual(rootNodeFromSignature.GetValue(), root);
	}

	/// <summary>
	/// Generate an XMSS^MT signature over <c>message</c> and advance the key's traversal state
	/// (RFC 8391 sec. 4.2.7). The key is held locked for the whole sequence, for the reason given on
	/// <see cref="XmssEngine.GenerateSignature"/>.
	/// </summary>
	public static byte[] GenerateMTSignature(XmssmtPrivateKeyParameters privateKey, byte[] message) {
		lock (privateKey) {
			return DoGenerateMTSignature(privateKey, message);
		}
	}

	private static byte[] DoGenerateMTSignature(XmssmtPrivateKeyParameters privateKey, byte[] message) {
		XmssmtParameters @params = privateKey.GetParameters();
		XmssParameters xmssParams = @params.XMSSParameters;
		WotsPlus wotsPlus = NewWOTSPlus(@params);
		if (privateKey.GetUsagesRemaining() <= 0) {
			throw new ExhaustedPrivateKeyException("no usages of private key remaining");
		}
		if (!HasTraversalState(privateKey)) {
			throw new System.InvalidOperationException("not initialized");
		}
		//
		// as the XMSS path above, on the layer zero state - the one whose leaf signs the message,
		// and so the one a second signature must never reuse. The allowance is the same one
		// BDSStateMap.validate(params, globalIndex) makes: on the first leaf of a subtree the
		// signer builds layer zero fresh, so the marked state carried over from the end of the
		// previous subtree is legitimate there and is about to be thrown away.
		//
		if (XmssUtil.GetLeafIndex(privateKey.GetIndex(), xmssParams.Height) != 0 && privateKey.GetBDSState().IsUsed()) {
			throw new System.InvalidOperationException("one time key at index " + privateKey.GetIndex() + " has already signed");
		}
		//
		// and the other half of the same question. The check above asks whether the layer zero
		// state has signed where it stands; this asks whether it is standing where the key says it
		// is. XMSS^MT records its position twice - the index field, and the per-layer states - and
		// they are advanced by separate statements, so a key can be holding two answers; the
		// constructor, rollKey() and both encoders all compare them, and this, the one place that
		// spends a one-time key, did not. What reaches here with them apart is a state map put back
		// into a live key through getBDSState(), or a key half restored: the signature it makes is
		// built for the leaf the index names and carries the authentication path of the leaf the
		// state is on, so it consumes a one-time key and does not verify. github #2414 and the
		// position-stored-twice rule it left behind; the single tree needs no counterpart, its
		// index being the BDS state's own. Ahead of the try below, as the checks above are: a
		// refused signature must not reach the roll.
		//
		privateKey.GetBDSState().ValidateIndex(@params, privateKey.GetIndex());
		//
		// and here for the reason the single tree gives: the secret material the descent below
		// reads is zeroized, so the signature would fail part way through it and reach the finally,
		// where markUsed() would mark a state no signature used and rollKey() would refuse the
		// destroyed key in its turn - replacing the exception it raised with its own.
		//
		if (privateKey.IsDestroyed()) {
			throw new System.InvalidOperationException("key destroyed");
		}
		//
		// the map's own monitor, held for the whole descent below and the roll that follows it.
		// This is the writer BDSStateMap's own javadoc is about: the layer states built below are
		// installed into the live map with put(), and a caller copying that map does not hold the
		// key's monitor, having reached the map through getBDSState(). Lock order is always key
		// then map; nothing takes them the other way round, a state map holding no reference to a
		// key.
		//
		BdsStateMap bdsState = privateKey.GetBDSState();
		lock (bdsState) {
			try {
				byte[] publicSeed = privateKey.GetPublicSeed();
				byte[] secretKeySeed = privateKey.GetSecretKeySeed();
				long globalIndex = privateKey.GetIndex();
				int xmssHeight = xmssParams.Height;
				/* compress message */
				byte[] random = wotsPlus.GetKhf().PRF(privateKey.GetSecretKeyPRF(), XmssUtil.ToBytesBigEndian(globalIndex, 32));
				byte[] concatenated = HMsgKey(random, privateKey.GetRoot(), globalIndex, @params.GetTreeDigestSize());
				byte[] messageDigest = wotsPlus.GetKhf().HMsg(concatenated, message);
				XmssmtSignature signature = (new XmssmtSignature.Builder(@params)).WithIndex(globalIndex).WithRandom(random).Build();
				/* layer 0 */
				long indexTree = XmssUtil.GetTreeIndex(globalIndex, xmssHeight);
				int indexLeaf = XmssUtil.GetLeafIndex(globalIndex, xmssHeight);
				/* reset xmss */
				wotsPlus.ImportKeys(new byte[@params.GetTreeDigestSize()], publicSeed);
				/* create signature with XMSS tree on layer 0 */
				/* adjust addresses */
				byte[] otsAddress = XmssAddress.OtsHashAddress(0, indexTree, indexLeaf);
				/* get authentication path from BDS */
				if (bdsState.Get(0) == null || indexLeaf == 0) {
					bdsState.Put(0, new Bds(xmssParams, publicSeed, secretKeySeed, otsAddress));
				}
				/* sign message digest */
				byte[][] wotsPlusSignature = WotsSign(wotsPlus, secretKeySeed, publicSeed, messageDigest, otsAddress);
				XmssReducedSignature reducedSignature = (new XmssReducedSignature.Builder(xmssParams)).WithWOTSPlusSignature(wotsPlusSignature).WithAuthPath(bdsState.Get(0).GetAuthenticationPath()).Build();
				signature.GetReducedSignatures().Add(reducedSignature);
				/* loop over remaining layers */
				for (int layer = 1; layer < @params.Layers; layer++) {
					/* get root of layer - 1 */
					XmssNode root = bdsState.Get(layer - 1).GetRoot();
					indexLeaf = XmssUtil.GetLeafIndex(indexTree, xmssHeight);
					indexTree = XmssUtil.GetTreeIndex(indexTree, xmssHeight);
					/* adjust addresses */
					otsAddress = XmssAddress.OtsHashAddress(layer, indexTree, indexLeaf);
					/* sign root digest of layer - 1 */
					wotsPlusSignature = WotsSign(wotsPlus, secretKeySeed, publicSeed, root.GetValue(), otsAddress);
					/* get authentication path from BDS */
					if (bdsState.Get(layer) == null || XmssUtil.IsNewBDSInitNeeded(globalIndex, xmssHeight, layer)) {
						bdsState.Put(layer, new Bds(xmssParams, publicSeed, secretKeySeed, otsAddress));
					}
					reducedSignature = (new XmssReducedSignature.Builder(xmssParams)).WithWOTSPlusSignature(wotsPlusSignature).WithAuthPath(bdsState.Get(layer).GetAuthenticationPath()).Build();
					signature.GetReducedSignatures().Add(reducedSignature);
				}
				return signature.ToByteArray();
			}
			finally {
				bdsState.MarkUsed();
				privateKey.RollKey();
			}
		}
	}

	/// <summary>
	/// Verify an XMSS^MT signature (RFC 8391 sec. 4.2.8). As with XMSS above, a signature that will
	/// not decode is reported as a failed verification rather than raised, and an absent one is
	/// raised.
	/// </summary>
	public static bool VerifyMTSignature(XmssmtPublicKeyParameters publicKey, byte[] message, byte[] signature) {
		XmssParameters xmssParams = publicKey.GetParameters().XMSSParameters;
		return VerifyMTSignature(publicKey, message, signature, xmssParams.HasLegacyHashPrefix()) || (RetryLegacyN24(xmssParams) && VerifyMTSignature(publicKey, message, signature, true));
	}

	private static bool VerifyMTSignature(XmssmtPublicKeyParameters publicKey, byte[] message, byte[] signature, bool legacyPrefix) {
		// ahead of the decode below, which a null does not fail: the builder takes a null signature
		// as a request for its set-the-fields branch instead, so what it returns is a signature with
		// no reduced signatures at all, and that reached the layer-0 get() further down - outside
		// the catch - as an IndexOutOfBoundsException
		if (signature == null) {
			throw new System.ArgumentNullException(null, "signature == null");
		}
		XmssmtParameters @params = publicKey.GetParameters();
		XmssParameters xmssParams = @params.XMSSParameters;
		WotsPlus wotsPlus = NewVerifierWOTSPlus(xmssParams, legacyPrefix);
		XmssmtSignature sig;
		try {
			sig = (new XmssmtSignature.Builder(@params)).WithSignature(signature).Build();
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			// malformed/truncated signature: do not propagate IllegalArgumentException
			return false;
		}
		// read once, as in verifySignature above and for the same reason
		byte[] root = publicKey.GetRoot();
		byte[] concatenated = HMsgKey(sig.GetRandom(), root, sig.GetIndex(), @params.GetTreeDigestSize());
		byte[] messageDigest = wotsPlus.GetKhf().HMsg(concatenated, message);
		long globalIndex = sig.GetIndex();
		int xmssHeight = xmssParams.Height;
		long indexTree = XmssUtil.GetTreeIndex(globalIndex, xmssHeight);
		int indexLeaf = XmssUtil.GetLeafIndex(globalIndex, xmssHeight);
		/* adjust xmss */
		wotsPlus.ImportKeys(new byte[@params.GetTreeDigestSize()], publicKey.GetPublicSeed());
		/* prepare addresses */
		byte[] otsAddress = XmssAddress.OtsHashAddress(0, indexTree, indexLeaf);
		/* get root node on layer 0 */
		XmssReducedSignature xmssMTSignature = sig.GetReducedSignatures().Get(0);
		XmssNode rootNode = XmssVerifierUtil.GetRootNodeFromSignature(wotsPlus, xmssHeight, messageDigest, xmssMTSignature, otsAddress, indexLeaf);
		for (int layer = 1; layer < @params.Layers; layer++) {
			xmssMTSignature = sig.GetReducedSignatures().Get(layer);
			indexLeaf = XmssUtil.GetLeafIndex(indexTree, xmssHeight);
			indexTree = XmssUtil.GetTreeIndex(indexTree, xmssHeight);
			/* adjust address */
			otsAddress = XmssAddress.OtsHashAddress(layer, indexTree, indexLeaf);
			/* get root node */
			rootNode = XmssVerifierUtil.GetRootNodeFromSignature(wotsPlus, xmssHeight, rootNode.GetValue(), xmssMTSignature, otsAddress, indexLeaf);
		}
		/* compare roots */
		return Arrays.ConstantTimeAreEqual(rootNode.GetValue(), root);
	}

	/// <summary>
	/// A fresh BDS traversal state for a key at <c>index</c>, built at the all-zero OTS hash
	/// address an XMSS key starts from.
	/// </summary>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if <c>index</c> is out of range for the parameter set.
	/// </remarks>
	public static Bds CreateBDS(XmssParameters @params, byte[] publicSeed, byte[] secretKeySeed, int index) {
		int height = @params.Height;
		// the state is reached by walking the tree one authentication path at a time, so an index
		// out of range has to be refused before the walk rather than by the walk: it would otherwise
		// cost a full tree of authentication paths - 2^h - 1 of them - to arrive at the same answer,
		// which at the RFC 8391 heights is minutes of work at h = 16 and hours at h = 20. This is
		// the check the encoded-key path (XMSSPrivateKeyParameters) makes on the index it reads, and
		// the one XMSSMTPrivateKeyParameters already made before building a state map.
		if (!IsStoredIndexValid(height, index)) {
			throw new System.ArgumentException("index out of bounds");
		}
		int maxIndex = (1 << height) - 1;
		if (index > maxIndex) {
			// every leaf is spent. There is no traversal state to walk to - the walk would step off
			// the end of the tree - and this is the state rollKey() leaves behind at the same point.
			return new Bds(@params, maxIndex, index);
		}
		return new Bds(@params, publicSeed, secretKeySeed, XmssAddress.OtsHashAddress(0, 0L, 0), index);
	}

	/// <summary>
	/// A fresh BDS traversal state map for an XMSS^MT key at <c>globalIndex</c>, the multi-tree
	/// counterpart of <see cref="XmssEngine.CreateBDS"/>.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The map a key at index 0 gets is empty, and stays that way until a signature needs a layer:
	/// XMSS^MT builds each layer's state lazily. So an empty map is not a missing one, and nothing
	/// downstream can tell an out-of-range index by looking at what this returns - the structural
	/// check in <c>BDSStateMap.validate()</c> passes over a map with no layers in it, and the
	/// index check walks the layers it does have. That is what makes the bound here the only place
	/// the index is answered, rather than one of two.
	/// </para><para>Throws <c>IllegalArgumentException</c> if <c>globalIndex</c> is out of range for the parameter set.</para>
	/// </remarks>
	public static BdsStateMap CreateBDSStateMap(XmssmtParameters @params, byte[] publicSeed, byte[] secretKeySeed, long globalIndex) {
		int totalHeight = @params.GetHeight();
		if (!IsStoredIndexValid(totalHeight, globalIndex)) {
			throw new System.ArgumentException("index out of bounds");
		}
		long maxIndex = (1L << totalHeight) - 1;
		if (globalIndex > maxIndex) {
			// every leaf of the hypertree is spent, and this is the state rollKey() leaves behind
			// at the same point - as on the single-tree side, where createBDS says the same.
			return new BdsStateMap(@params, maxIndex);
		}
		return new BdsStateMap(@params, globalIndex, publicSeed, secretKeySeed);
	}

	/// <summary>The traversal state for the next index, i.e. with the authentication path advanced one leaf.</summary>
	public static Bds GetNextBDSState(Bds bdsState, byte[] publicSeed, byte[] secretKeySeed) {
		return bdsState.GetNextState(publicSeed, secretKeySeed, XmssAddress.OtsHashAddress(0, 0L, 0));
	}

	/// <summary>
	/// The BDS traversal state as it is carried in an XMSS private key encoding, with its checksum
	/// bound to the owning key's public seed (github #2414). The form is the versioned one
	/// <c>BDSStateCodec</c> defines, and this is where every one written comes from: the key
	/// parameters class reaches it for toByteArray() and for the state half of equals(), and
	/// XmssKeyUtil for the PKCS#8 encoding.
	/// </summary>
	/// <remarks>
	/// The legacy Java-serialized form is a decode-side concern only. A key written before that
	/// codec existed carries one and <see cref="XmssEngine.GetBDSFromEncoding"/> still reads it,
	/// but nothing has written one since.
	/// </remarks>
	public static byte[] GetEncodedBDSState(Bds bdsState, byte[] publicSeed) {
		return XmssUtil.Serialize(bdsState, publicSeed);
	}

	/// <summary>
	/// The BDS traversal state as it is carried in an XMSS^MT private key encoding, with its
	/// checksum bound to the owning key's public seed (github #2414).
	/// </summary>
	public static byte[] GetEncodedBDSState(BdsStateMap bdsState, byte[] publicSeed) {
		return XmssUtil.Serialize(bdsState, publicSeed);
	}

	/// <summary>
	/// Zeroize the secret material a BDS traversal state retains - the WOTS+ secret key its
	/// hash-function instance imported for the last leaf it processed, which is a future leaf's
	/// one-time key while the tree is not exhausted. The tree nodes are kept; they are not secret.
	/// </summary>
	/// <remarks>
	/// Here rather than as a public method on <c>BDS</c> because the state classes are the engine's
	/// and the caller is <c>XMSSPrivateKeyParameters.destroy()</c> in another package: this is the
	/// same reason <see cref="XmssEngine.GetEncodedBDSState"/> and <see cref="XmssEngine.HasTraversalState"/> sit here.
	/// </remarks>
	public static void ClearSecrets(Bds bdsState) {
		bdsState.ClearSecrets();
	}

	/// <summary>
	/// Zeroize the secret material retained by every layer of an XMSS^MT traversal state; see
	/// <see cref="XmssEngine.ClearSecrets"/>.
	/// </summary>
	public static void ClearSecrets(BdsStateMap bdsState) {
		bdsState.ClearSecrets();
	}

	/// <summary>
	/// The XMSS^MT traversal state for the leaf after <c>globalIndex</c>, for the key parameters
	/// class rolling its own key on. The state passed in is left where it is and a new one comes
	/// back, as <see cref="XmssEngine.GetNextBDSState"/> does for the single tree.
	/// </summary>
	/// <remarks>
	/// <para>
	/// That it returns the advanced state rather than advancing the one it is given is what makes it
	/// safe to be public - and public it has to be, the key parameters class being in another
	/// package and Java having no way to say "callable from these two packages only". A state map is
	/// reachable from a live private key through its getBDSState(), so a version of this that
	/// advanced its argument let a holder move a key's state out from under the index the key still
	/// reported. A key whose two records of its position disagree signs a second message under a
	/// one-time key it has already spent, against RFC 8391 sec. 1.1, and that signature verifies.
	/// </para><para>
	/// With the state replaced instead, the two records move together or not at all: the key assigns
	/// both, a failure part way through leaves it on the index it was already on, and a holder
	/// calling this gets a state map of its own while the key keeps the one it had. Nothing is left
	/// for the signer to check, and the one remaining way for a key's index and state to part - a
	/// stored key written or restored wrongly - is refused when the key is built.
	/// </para>
	/// </remarks>
	public static BdsStateMap GetNextBDSStateMap(BdsStateMap bdsState, XmssmtParameters @params, long globalIndex, byte[] publicSeed, byte[] secretKeySeed) {
		return bdsState.GetNextState(@params, globalIndex, publicSeed, secretKeySeed);
	}

	/// <summary>
	/// Recover an XMSS BDS traversal state from a private key encoding, checking its checksum
	/// against the owning key's public seed (github #2414).
	/// </summary>
	public static Bds GetBDSFromEncoding(byte[] encoding, byte[] publicSeed) {
		return (Bds)XmssUtil.Deserialize(encoding, typeof(Bds), publicSeed);
	}

	/// <summary>
	/// Recover an XMSS^MT BDS traversal state from a private key encoding, checking its checksum
	/// against the owning key's public seed (github #2414).
	/// </summary>
	public static BdsStateMap GetBDSStateMapFromEncoding(byte[] encoding, byte[] publicSeed) {
		return (BdsStateMap)XmssUtil.Deserialize(encoding, typeof(BdsStateMap), publicSeed);
	}

	/// <summary>
	/// Whether <c>index</c> is in range for the index field of a stored private key over a tree of
	/// this height, i.e. 0 &lt;= index &lt;= 2^height.
	/// </summary>
	/// <remarks>
	/// The bound is one leaf wider than the 0 &lt;= index &lt; 2^height an index a signature can
	/// be made at satisfies, because a key that has been used up carries the index one past its
	/// last leaf: that is the placeholder traversal state
	/// <see cref="Bds"/> installs when the final one-time key is consumed, it is what makes the key report
	/// no usages remaining, and both <c>BDS.validate()</c> and the BDS serialization admit it. A
	/// key's final state is the one state that most needs to survive being written out and read
	/// back, so the private key encoding has to carry it rather than reject it. The tighter bound
	/// against the key's own maximum index is applied by <c>BDS.validate()</c> once the traversal
	/// state itself has been recovered.
	/// </remarks>
	public static bool IsStoredIndexValid(int height, long index) {
		return index >= 0 && index <= (1L << height);
	}

	/// <summary>
	/// The key H_msg is applied under when a message is compressed, r || root || toByte(idx_sig, n)
	/// of RFC 8391 sec. 4.1.9 and 4.2.7, built straight into the one 3n-byte array
	/// <c>KeyedHashFunctions.HMsg</c> reads.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The four call sites - sign and verify, XMSS and XMSS^MT - had each written this as an
	/// Arrays.concatenate of three pieces, the last of which was an n-byte array that
	/// XMSSUtil.toBytesBigEndian allocated only for concatenate to copy in and drop. The index is
	/// written here in place instead, over the zeros a fresh array already carries.
	/// </para><para>
	/// Taking n of r and n of root rather than however many each happens to hold is not a new
	/// assumption: r is a PRF output or a signature field the builder took at exactly n, and root
	/// is a key field validateOrAllocate pinned there, so all four sites already had both at n.
	/// What changes is that one that somehow were not would fail here rather than quietly produce a
	/// key of another length for H_msg to hash. The min is toBytesBigEndian's, kept so the two say
	/// the same thing about a size under eight bytes; no parameter set WOTSPlusOid admits comes
	/// near that.</para>
	/// </remarks>
	private static byte[] HMsgKey(byte[] random, byte[] root, long index, int n) {
		byte[] concatenated = new byte[3 * n];
		JavaSystem.Arraycopy(random, 0, concatenated, 0, n);
		JavaSystem.Arraycopy(root, 0, concatenated, n, n);
		int len = JavaMath.Min(n, 8);
		Pack.LongToBigEndian_Low(index, concatenated, (3 * n) - len, len);
		return concatenated;
	}

	/// <summary>
	/// Return <c>value</c> once it is confirmed to be <c>size</c> bytes long, or a freshly
	/// allocated all-zero array of that size if <c>value</c> is null. <c>name</c> is how the
	/// field is named in the message a wrong-sized one is refused with.
	/// </summary>
	/// <remarks>
	/// Shared by the four key parameter classes and the two signature classes, which take their
	/// optional n-byte fields on the same terms and so must say the same thing about one that is
	/// the wrong size.
	/// </remarks>
	public static byte[] ValidateOrAllocate(byte[] value, int size, string name) {
		return XmssUtil.ValidateOrAllocate(value, size, name);
	}

	/// <summary>
	/// Refuse a request for a key shard of <c>usageCount</c> signatures from a key with
	/// <c>usagesRemaining</c> left: a shard of none, and a shard of more than the key has.
	/// </summary>
	/// <param name="usageCount">signatures asked for.</param>
	/// <param name="usagesRemaining">signatures the key has left, read under the key's own monitor.</param>
	/// <remarks>
	/// Shared by the two private key classes, which mean the same thing by both and had said it in
	/// the same words twice - and the words are the contract, since a message is what a caller
	/// catching IllegalArgumentException has to tell the two cases apart by. Beside
	/// validateOrAllocate above for the same reason it is here: the four key classes and the two
	/// signature classes take their optional n-byte fields on the same terms, and this is the
	/// terms both key classes hand out a shard on.
	/// </remarks>
	public static void ValidateShardSize(int usageCount, long usagesRemaining) {
		if (usageCount < 1) {
			throw new System.ArgumentException("cannot ask for a shard with 0 keys");
		}
		if (usageCount > usagesRemaining) {
			throw new System.ArgumentException("usageCount exceeds usages remaining");
		}
	}

	/// <summary>
	/// The root of an XMSS^MT key's top tree, computed from its seeds under these parameters: what a
	/// private key built from its seeds alone, with no stored state, compares against the root it
	/// declares to learn whether it is a key BC 1.87 and earlier generated - see
	/// <see cref="XmssEngine.IsLegacy"/>, which a stored state answers instead. One tree of height
	/// h / d, as key generation builds.
	/// </summary>
	public static byte[] GetRootFromSeeds(XmssmtParameters @params, byte[] publicSeed, byte[] secretKeySeed) {
		byte[] otsAddress = XmssAddress.OtsHashAddress(@params.Layers - 1, 0L, 0);
		return (new Bds(@params.XMSSParameters, publicSeed, secretKeySeed, otsAddress)).GetRoot().GetValue();
	}

	/// <summary>
	/// Whether a traversal state belongs to a key BC 1.87 and earlier generated, as one in the encodings
	/// those releases wrote does, which predate the record: version 1 of the binary form, or the Java
	/// serialized form. The state of every key generated since records that it is not.
	/// </summary>
	/// <remarks>
	/// A legacy key derives its WOTS+ private keys as PRF(PRF(SK_SEED, ADRS), toByte(i, 32)) rather
	/// than the PRFkeygen(SK_SEED, SEED || ADRS) of SP 800-208 sec. 6.2, and at n = 24 prefixes its
	/// keyed hash functions with toByte(x, 24) rather than the toByte(x, 4) of SP 800-208 sec. 5.2
	/// and 5.4. A private key decoding one has to go on doing both: its tree, and so its public key,
	/// was computed that way, and nothing in a public key says which way it was. The private key
	/// classes ask this of the state they have just decoded to choose their parameter set, and
	/// <see cref="Bds.Validate"/> refuses a state whose record disagrees with the parameter
	/// set it is put under.
	/// </remarks>
	public static bool IsLegacy(Bds bdsState) {
		return bdsState.IsLegacy();
	}

	/// <summary>
	/// The XMSS^MT counterpart of <see cref="XmssEngine.IsLegacy"/>. The record is the map's own, so that a map
	/// with no layer states in it - a key at index 0 that has not signed, or an exhausted one - still
	/// carries it.
	/// </summary>
	public static bool IsLegacy(BdsStateMap bdsState) {
		return bdsState.IsLegacy();
	}

	internal static WotsPlus NewWOTSPlus(XmssParameters @params) {
		return new WotsPlus(NewWOTSPlusParameters(@params));
	}

	internal static WotsPlusParameters NewWOTSPlusParameters(XmssParameters @params) {
		return new WotsPlusParameters(@params.TreeDigestOID, @params.TreeDigestSize, @params.HasLegacyKeyDerivation());
	}

	internal static WotsPlus NewWOTSPlus(XmssmtParameters @params) {
		return NewWOTSPlus(@params.XMSSParameters);
	}

	/// <summary>
	/// The WOTS+ instance a signature is verified with: the parameter set's own, or for an n = 24 set
	/// one hashing with the toByte(x, 24) prefix of BC 1.85 to 1.87 when legacyPrefix is set.
	/// </summary>
	private static WotsPlus NewVerifierWOTSPlus(XmssParameters @params, bool legacyPrefix) {
		return new WotsPlus(new WotsPlusParameters(@params.TreeDigestOID, @params.TreeDigestSize, legacyPrefix));
	}

	/// <summary>
	/// Whether an n = 24 signature that failed to verify as SP 800-208 specifies should be tried again
	/// with the toByte(x, 24) hash prefix BC 1.85 to 1.87 used, which only
	/// <see cref="Properties.XmssVerifyLegacyN24"/> allows. A public key carries the same parameter set
	/// identifier whichever way its key hashed, so the SP 800-208 form is always tried first and this
	/// second attempt is off by default, leaving a legacy signature rejected unless the caller asks.
	/// Accepting both does not help a forger: either way the signature has to reach the 192-bit root
	/// of the public key.
	/// </summary>
	private static bool RetryLegacyN24(XmssParameters @params) {
		return @params.TreeDigestSize == WotsPlusParameters.SHORT_PREFIX_DIGEST_SIZE && !@params.HasLegacyHashPrefix() && Properties.IsOverrideSet(Properties.XmssVerifyLegacyN24);
	}

	/// <summary>
	/// Refuse to generate a new key under a legacy parameter set. Those exist only so that keys BC
	/// 1.87 and earlier wrote go on signing; a parameter set taken off such a key and handed back to a
	/// key pair generator would otherwise make another key of the kind SP 800-208 does not allow, and
	/// at n = 24 one nothing else can verify.
	/// </summary>
	private static void CheckNotLegacy(bool legacy) {
		if (legacy) {
			throw new System.ArgumentException("cannot generate a key with legacy parameters: use the parameter set from lookupByOID or a constructor");
		}
	}

	/// <summary>Signs the n-byte messageDigest with the one-time key at the given OTS hash address.</summary>
	/// <remarks>
	/// The length is checked against the WOTS+ instance's own n - the one khf and chain use - and
	/// this is the only place it is checked: nothing downstream would catch a wrong length, since
	/// convertToBaseW faults a digest that is too short ("outLength too big") but silently truncates
	/// one that is too long, so two different digests could sign to the same signature. What reaches
	/// here is either a khf.HMsg output, exactly n bytes by construction, or the root of a stored
	/// BDS state, which BDS.validate(XMSSParameters) has already pinned to non-null and exactly n
	/// before the key holding it could be constructed.
	/// </remarks>
	private static byte[][] WotsSign(WotsPlus wotsPlus, byte[] secretKeySeed, byte[] publicSeed, byte[] messageDigest, byte[] otsAddress) {
		if (messageDigest.Length != wotsPlus.GetParams().GetTreeDigestSize()) {
			throw new System.ArgumentException("size of messageDigest needs to be equal to size of digest");
		}
		/* (re)initialize WOTS+ instance */
		wotsPlus.ImportSecretKey(secretKeySeed, otsAddress, publicSeed);
		/* create WOTS+ signature */
		return wotsPlus.Sign(messageDigest, otsAddress);
	}
}
