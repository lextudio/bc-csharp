namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IDigest = Org.BouncyCastle.Crypto.IDigest;

/// <summary>
/// The LMS and HSS operations of RFC 8554 that the key parameter classes in
/// <c>org.bouncycastle.crypto.params</c> and the key pair generators in
/// <c>org.bouncycastle.crypto.generators</c> call into. This is the whole public surface of the
/// engine: the value classes for one-time keys and signatures, the seed derivation and the
/// encoding helpers are package-private and no compatibility is promised for them. Applications
/// sign and verify through <see cref="LmsSigner"/> /
/// <see cref="HssSigner"/>, or the
/// <see cref="ILmsContextBasedSigner"/> /
/// <see cref="ILmsContextBasedVerifier"/> the key classes implement.
/// </summary>
public sealed partial class LmsEngine {
	private const short D_LEAF = unchecked((short)(0x8282));

	private const short D_INTR = unchecked((short)(0x8383));

	private LmsEngine() {
	}

	//
	// Merkle tree construction (RFC 8554 sec. 5.3, Algorithm 5 / 6).
	//
	/// <summary>The digest an LMS tree over the given parameters is built with.</summary>
	public static IDigest CreateDigest(LMSigParameters sigParameters) {
		return DigestUtil.GetDigest(sigParameters);
	}

	/// <summary>
	/// Leaf node r of the tree: H(I || u32str(r) || u16str(D_LEAF) || OTS_PUB_HASH[q]), where the
	/// one-time public key for leaf q is derived from the master secret.
	/// </summary>
	/// <param name="H">the tree digest, from <see cref="LmsEngine.CreateDigest"/>; reset on return.</param>
	public static byte[] ComputeLeaf(IDigest H, LMOtsParameters otsParameters, byte[] I, int r, int q, byte[] masterSecret) {
		byte[] K = LMOts.LmsOtsGeneratePublicKey(otsParameters, I, q, masterSecret);
		LmsUtilities.ByteArray(I, H);
		LmsUtilities.U32Str(r, H);
		LmsUtilities.U16Str(D_LEAF, H);
		LmsUtilities.ByteArray(K, H);
		byte[] T = new byte[H.GetDigestSize()];
		H.DoFinal(T, 0);
		return T;
	}

	/// <summary>Interior node r of the tree: H(I || u32str(r) || u16str(D_INTR) || T[2r] || T[2r+1]).</summary>
	/// <param name="H">the tree digest, from <see cref="LmsEngine.CreateDigest"/>; reset on return.</param>
	public static byte[] ComputeNode(IDigest H, byte[] I, int r, byte[] left, byte[] right) {
		LmsUtilities.ByteArray(I, H);
		LmsUtilities.U32Str(r, H);
		LmsUtilities.U16Str(D_INTR, H);
		LmsUtilities.ByteArray(left, H);
		LmsUtilities.ByteArray(right, H);
		byte[] T = new byte[H.GetDigestSize()];
		H.DoFinal(T, 0);
		return T;
	}

	//
	// Signing.
	//
	/// <summary>
	/// The context a message is absorbed into before signing with one-time key q of an LMS tree
	/// (RFC 8554 sec. 5.4.1): the randomiser C is derived and the I || q || D_MESG || C prefix is
	/// already absorbed. Consumed by <see cref="LmsEngine.GenerateSign"/>.
	/// </summary>
	public static LmsContext GenerateSignContext(LMSigParameters sigParameters, LMOtsParameters otsParameters, byte[] I, int q, byte[] masterSecret, byte[][] path) {
		return (new LMOtsPrivateKey(otsParameters, I, q, masterSecret)).GetSignatureContext(sigParameters, path);
	}

	/// <summary>
	/// Attach the signed public key chain of an HSS signature (RFC 8554 sec. 6.1) to the context
	/// for its leaf tree, so that <see cref="LmsEngine.GenerateHssSignature"/> can emit it.
	/// </summary>
	/// <param name="signatures">
	/// the L - 1 chaining signatures, signatures[i] made by tree i over the
	///                   public key of tree i + 1.
	/// </param>
	/// <param name="publicKeys">the public keys of trees 1 .. L - 1.</param>
	public static LmsContext WithSignedPublicKeys(LmsContext context, LmsSignature[] signatures, LmsPublicKeyParameters[] publicKeys) {
		LmsSignedPubKey[] signedPubKeys = new LmsSignedPubKey[signatures.Length];
		for (int i = 0; i != signedPubKeys.Length; i++) {
			signedPubKeys[i] = new LmsSignedPubKey(signatures[i], publicKeys[i]);
		}
		return context.WithSignedPublicKeys(signedPubKeys);
	}

	/// <summary>
	/// Complete an LMS signature over the message absorbed into a context from
	/// <see cref="LmsEngine.GenerateSignContext"/>.
	/// </summary>
	public static LmsSignature GenerateSign(LmsContext context) {
		return context.GenerateSignature();
	}

	/// <summary>
	/// Complete and encode an HSS signature over the message absorbed into a context from
	/// <see cref="LmsEngine.GenerateSignContext"/> that has had its chain attached with <see cref="LmsEngine.WithSignedPublicKeys"/>.
	/// </summary>
	/// <param name="L">the number of levels in the HSS key.</param>
	public static byte[] GenerateHssSignature(int L, LmsContext context) {
		try {
			return (new HssSignature(L - 1, context.GetSignedPubKeys(), GenerateSign(context))).GetEncoded();
		}
		catch (System.IO.IOException e) {
			throw Exceptions.IllegalStateException("unable to encode signature: " + e.Message, e);
		}
	}

	//
	// Verification.
	//
	/// <remarks>Deprecated. use <see cref="LmsPublicKeyParameters.GenerateLmsContext"/> instead.</remarks>
	public static LmsContext GenerateVerifyContext(LmsPublicKeyParameters publicKey, byte[] signature) {
		return publicKey.GenerateLmsContext(signature);
	}

	/// <summary>
	/// The context a message is absorbed into before verifying a decoded LMS signature against a
	/// public key: the LM-OTS verification context of the leaf the signature names. Public only
	/// because <see cref="LmsPublicKeyParameters.GenerateLmsContext"/> lives in another package;
	/// callers holding an encoded signature use that.
	/// </summary>
	/// <remarks>
	/// The typecode and leaf-number checks RFC 8554 sec. 5.4.2 requires before a signature is
	/// processed happen here: step 2g refuses a signature whose LMS typecode is not the one from the
	/// public key, and step 2i refuses a leaf number q outside the tree. Without the first, the path
	/// computation took its height and tree digest from the parameter set the signature named rather
	/// than the key's, so a signature claiming h25 drove a 25-level computation against an h5 key;
	/// without the second, an out-of-range q flowed into the node arithmetic and was left to be caught
	/// by the candidate-root comparison. Neither was a forgery under a secure hash - the domain
	/// separation and the final comparison saw to that - but both are work the specification says to
	/// refuse up front.
	/// </remarks>
	public static LmsContext GenerateVerifyContext(LmsPublicKeyParameters publicKey, LmsSignature signature) {
		LMSigParameters sigParameters = publicKey.SigParameters;
		if (signature.GetParameter().GetType() != sigParameters.GetType()) {
			throw new System.ArgumentException("lms type from lms signature does not match lms type" + " from public key");
		}
		int q = signature.Q;
		if (q < 0 || q >= (1 << sigParameters.H)) {
			throw new System.ArgumentException("lms leaf number q from lms signature is outside the" + " public key's tree");
		}
		int ots_typecode = publicKey.OtsParameters.GetType();
		if (signature.OtsSignature.GetType().GetType() != ots_typecode) {
			throw new System.ArgumentException("ots type from lsm signature does not match ots" + " signature type from embedded ots signature");
		}
		LMOtsParameters otsParameters = LMOtsParameters.GetParametersForType(ots_typecode);
		LMOtsPublicKey otsPublicKey = new LMOtsPublicKey(otsParameters, publicKey.GetI(), q, null);
		return otsPublicKey.CreateOtsContext(signature);
	}

	/// <summary>
	/// Verify the LMS signature a context from <see cref="LmsPublicKeyParameters.GenerateLmsContext"/>
	/// carries over the message absorbed into it (RFC 8554 sec. 5.4.2, Algorithm 6).
	/// </summary>
	public static bool VerifySignature(LmsPublicKeyParameters publicKey, LmsContext context) {
		object contextSignature = context.Signature;
		// Guaranteed by every route the library has to a verification context, all of which reach
		// LMOtsPublicKey.createOtsContext with a decoded LMS signature. No public path to mis-construction.
		if (!(contextSignature is LmsSignature)) {
			throw new System.InvalidOperationException("context was not created from an LMS signature");
		}
		LmsSignature signature = (LmsSignature)contextSignature;
		LMSigParameters sigParameters = signature.GetParameter();
		byte[][] path = signature.Y;
		// Kc, the LM-OTS public key the signature computes for itself
		byte[] Kc = context.CalculateKc();
		byte[] I = publicKey.GetI();
		IDigest digest = DigestUtil.GetDigest(sigParameters);
		// The node the walk is at, and the hash it has computed for it: the leaf of the one-time key that
		// signed, then each parent in turn, leaving the root the signature claims.
		// RFC 8554 sec. 5.4.2 step 4: node_num = 2^h + q, tmp = H(I || u32str(node_num) || u16str(D_LEAF) || Kc)
		int node_num = (1 << sigParameters.H) + signature.Q;
		byte[] nodeHash = new byte[digest.GetDigestSize()];
		digest.BlockUpdate(I, 0, I.Length);
		LmsUtilities.U32Str(node_num, digest);
		LmsUtilities.U16Str(D_LEAF, digest);
		digest.BlockUpdate(Kc, 0, Kc.Length);
		digest.DoFinal(nodeHash, 0);
		int i = 0;
		while (node_num > 1) {
			// The path and the node count can get out of sync with an invalid signature, so fail gracefully
			// rather than index past the path the signature carries.
			if (i >= path.Length) {
				return false;
			}
			byte[] siblingHash = path[i++];
			// The node's parity decides which side its sibling from the path goes on - left for an odd node,
			// right for an even one - while the hash itself is over the parent (RFC 8554 sec. 5.4.2 step 4).
			bool isOdd = (node_num & 1) == 1;
			node_num >>= 1;
			byte[] left = isOdd ? siblingHash : nodeHash;
			byte[] right = isOdd ? nodeHash : siblingHash;
			digest.BlockUpdate(I, 0, I.Length);
			LmsUtilities.U32Str(node_num, digest);
			LmsUtilities.U16Str(D_INTR, digest);
			digest.BlockUpdate(left, 0, left.Length);
			digest.BlockUpdate(right, 0, right.Length);
			digest.DoFinal(nodeHash, 0);
		}
		return Arrays.ConstantTimeAreEqual(publicKey.GetT1(), nodeHash);
	}

	internal static bool VerifySignature(LmsPublicKeyParameters publicKey, LmsSignature signature, byte[] message) {
		LmsContext context = GenerateVerifyContext(publicKey, signature);
		LmsUtilities.ByteArray(message, context);
		return VerifySignature(publicKey, context);
	}

	/// <summary>
	/// The context a message is absorbed into before verifying an encoded HSS signature against a
	/// public key: the signature's signed public key chain is decoded and attached, and the context
	/// is for its leaf tree. Consumed by <see cref="LmsEngine.VerifyHssSignature"/>.
	/// </summary>
	/// <remarks>
	/// Throws <c>IllegalStateException</c> if the signature does not decode or its level count does not
	///                               match the key's.
	/// </remarks>
	public static LmsContext GenerateHSSVerifyContext(HssPublicKeyParameters publicKey, byte[] signature) {
		HssSignature hssSignature;
		try {
			hssSignature = HssSignature.GetInstance(signature, publicKey.L);
		}
		catch (System.IO.IOException e) {
			throw Exceptions.IllegalStateException("cannot parse signature", e);
		}
		LmsSignedPubKey[] signedPubKeys = hssSignature.SignedPubKey;
		LmsPublicKeyParameters key;
		if (signedPubKeys.Length != 0) {
			key = signedPubKeys[signedPubKeys.Length - 1].PublicKey;
		}
		else {
			key = publicKey.LmsPublicKey;
		}
		return GenerateVerifyContext(key, hssSignature.Signature).WithSignedPublicKeys(signedPubKeys);
	}

	/// <summary>
	/// Verify the HSS signature a context from <see cref="LmsEngine.GenerateHSSVerifyContext"/> carries over the
	/// message absorbed into it (RFC 8554 sec. 6.3): each chaining signature over the next tree's
	/// public key, then the leaf tree's signature over the message.
	/// </summary>
	public static bool VerifyHssSignature(HssPublicKeyParameters publicKey, LmsContext context) {
		bool passed = true;
		LmsSignedPubKey[] sigKeys = context.GetSignedPubKeys();
		if (sigKeys.Length != publicKey.L - 1) {
			return false;
		}
		LmsPublicKeyParameters key = publicKey.LmsPublicKey;
		for (int i = 0; i < sigKeys.Length; i++) {
			LmsSignature sig = sigKeys[i].Signature;
			byte[] msg = EncodePublicKey(sigKeys[i].PublicKey);
			passed &= VerifySignature(key, sig, msg);
			key = sigKeys[i].PublicKey;
		}
		return passed & VerifySignature(key, context);
	}

	//
	// HSS key management (RFC 8554 sec. 6.1).
	//
	/// <remarks>Deprecated. Use <see cref="HssPrivateKeyParameters.Generate"/>.</remarks>
	public static HssPrivateKeyParameters GenerateHSSKeyPair(HssKeyGenerationParameters parameters) {
		return HssPrivateKeyParameters.Generate(parameters);
	}

	private static byte[] EncodePublicKey(LmsPublicKeyParameters publicKey) {
		try {
			return publicKey.GetEncoded();
		}
		catch (System.IO.IOException e) {
			throw Exceptions.IllegalStateException("unable to encode public key", e);
		}
	}

	/// <summary>
	/// Derive the identifier and master seed of the tree below one-time key q of an LMS tree
	/// (the child of leaf q in an HSS hierarchy).
	/// </summary>
	/// <returns>{ I of the child tree (16 bytes), master seed of the child tree (n bytes) }.</returns>
	public static byte[][] DeriveChildKey(LMOtsParameters otsParameters, byte[] I, byte[] masterSecret, int q) {
		int n = otsParameters.N;
		SeedDerive derive = new SeedDerive(I, masterSecret, DigestUtil.GetDigest(otsParameters));
		derive.SetQ(q);
		derive.SetJ(~1);
		byte[] childSeed = new byte[n];
		derive.DeriveSeed(childSeed, true);
		byte[] postImage = new byte[n];
		derive.DeriveSeed(postImage, false);
		byte[] childI = new byte[16];
		JavaSystem.Arraycopy(postImage, 0, childI, 0, childI.Length);
		return new byte[][] { childI, childSeed };
	}
}
