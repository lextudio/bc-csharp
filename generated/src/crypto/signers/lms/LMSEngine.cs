namespace Org.BouncyCastle.Crypto.Signers.Lms;

using Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using HssKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.HssKeyGenerationParameters;
using HssPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.HssPrivateKeyParameters;
using HssPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.HssPublicKeyParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using LMOtsParameters = Org.BouncyCastle.Crypto.Parameters.LMOtsParameters;
using LMSigParameters = Org.BouncyCastle.Crypto.Parameters.LMSigParameters;
using LmsPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.LmsPublicKeyParameters;

/*
 * The LMS and HSS operations of RFC 8554 that the key parameter classes in
 * {@link org.bouncycastle.crypto.params} and the key pair generators in
 * {@link org.bouncycastle.crypto.generators} call into. This is the whole public surface of the
 * engine: the value classes for one-time keys and signatures, the seed derivation and the
 * encoding helpers are package-private and no compatibility is promised for them. Applications
 * sign and verify through {@link org.bouncycastle.crypto.signers.LMSSigner} /
 * {@link org.bouncycastle.crypto.signers.HSSSigner}, or the
 * {@link org.bouncycastle.crypto.signers.LMSContextBasedSigner} /
 * {@link org.bouncycastle.crypto.signers.LMSContextBasedVerifier} the key classes implement.
 */
public sealed partial class LmsEngine {
	private const short D_LEAF = unchecked((short)(0x8282));

	private const short D_INTR = unchecked((short)(0x8383));

	private LmsEngine() {
	}

	//
	// Merkle tree construction (RFC 8554 sec. 5.3, Algorithm 5 / 6).
	//
	/*
	 * The digest an LMS tree over the given parameters is built with.
	 */
	public static IDigest CreateDigest(LMSigParameters sigParameters) {
		return DigestUtil.GetDigest(sigParameters);
	}

	/*
	 * Leaf node r of the tree: H(I || u32str(r) || u16str(D_LEAF) || OTS_PUB_HASH[q]), where the
	 * one-time public key for leaf q is derived from the master secret.
	 *
	 * @param H the tree digest, from {@link #createDigest(LMSigParameters)}; reset on return.
	 */
	public static byte[] ComputeLeaf(IDigest H, LMOtsParameters otsParameters, byte[] I, int r, int q, byte[] masterSecret) {
		byte[] K = LM_Ots.Lms_ots_generatePublicKey(otsParameters, I, q, masterSecret);
		LmsUtils.ByteArray(I, H);
		LmsUtils.U32str(r, H);
		LmsUtils.U16str(D_LEAF, H);
		LmsUtils.ByteArray(K, H);
		byte[] T = new byte[H.GetDigestSize()];
		H.DoFinal(T, 0);
		return T;
	}

	/*
	 * Interior node r of the tree: H(I || u32str(r) || u16str(D_INTR) || T[2r] || T[2r+1]).
	 *
	 * @param H the tree digest, from {@link #createDigest(LMSigParameters)}; reset on return.
	 */
	public static byte[] ComputeNode(IDigest H, byte[] I, int r, byte[] left, byte[] right) {
		LmsUtils.ByteArray(I, H);
		LmsUtils.U32str(r, H);
		LmsUtils.U16str(D_INTR, H);
		LmsUtils.ByteArray(left, H);
		LmsUtils.ByteArray(right, H);
		byte[] T = new byte[H.GetDigestSize()];
		H.DoFinal(T, 0);
		return T;
	}

	//
	// Signing.
	//
	/*
	 * The context a message is absorbed into before signing with one-time key q of an LMS tree
	 * (RFC 8554 sec. 5.4.1): the randomiser C is derived and the I || q || D_MESG || C prefix is
	 * already absorbed. Consumed by {@link #generateSign(LMSContext)}.
	 */
	public static LmsContext GenerateSignContext(LMSigParameters sigParameters, LMOtsParameters otsParameters, byte[] I, int q, byte[] masterSecret, byte[][] path) {
		return (new LMOtsPrivateKey(otsParameters, I, q, masterSecret)).GetSignatureContext(sigParameters, path);
	}

	/*
	 * Attach the signed public key chain of an HSS signature (RFC 8554 sec. 6.1) to the context
	 * for its leaf tree, so that {@link #generateHSSSignature(int, LMSContext)} can emit it.
	 *
	 * @param signatures the L - 1 chaining signatures, signatures[i] made by tree i over the
	 *                   public key of tree i + 1.
	 * @param publicKeys the public keys of trees 1 .. L - 1.
	 */
	public static LmsContext WithSignedPublicKeys(LmsContext context, LmsSignature[] signatures, LmsPublicKeyParameters[] publicKeys) {
		LmsSignedPubKey[] signedPubKeys = new LmsSignedPubKey[signatures.Length];
		for (int i = 0; i != signedPubKeys.Length; i++) {
			signedPubKeys[i] = new LmsSignedPubKey(signatures[i], publicKeys[i]);
		}
		return context.WithSignedPublicKeys(signedPubKeys);
	}

	/*
	 * Complete an LMS signature over the message absorbed into a context from
	 * {@link #generateSignContext}.
	 */
	public static LmsSignature GenerateSign(LmsContext context) {
		return context.GenerateSignature();
	}

	/*
	 * Complete and encode an HSS signature over the message absorbed into a context from
	 * {@link #generateSignContext} that has had its chain attached with {@link #withSignedPublicKeys}.
	 *
	 * @param L the number of levels in the HSS key.
	 */
	public static byte[] GenerateHSSSignature(int L, LmsContext context) {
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
	/*
	 * @deprecated use {@link LMSPublicKeyParameters#generateLMSContext(byte[])} instead.
	 */
	public static LmsContext GenerateVerifyContext(LmsPublicKeyParameters publicKey, byte[] signature) {
		return publicKey.GenerateLMSContext(signature);
	}

	/*
	 * The context a message is absorbed into before verifying a decoded LMS signature against a
	 * public key: the LM-OTS verification context of the leaf the signature names. Public only
	 * because {@link LMSPublicKeyParameters#generateLMSContext(byte[])} lives in another package;
	 * callers holding an encoded signature use that.
	 * <p>
	 * The typecode and leaf-number checks RFC 8554 sec. 5.4.2 requires before a signature is
	 * processed happen here: step 2g refuses a signature whose LMS typecode is not the one from the
	 * public key, and step 2i refuses a leaf number q outside the tree. Without the first, the path
	 * computation took its height and tree digest from the parameter set the signature named rather
	 * than the key's, so a signature claiming h25 drove a 25-level computation against an h5 key;
	 * without the second, an out-of-range q flowed into the node arithmetic and was left to be caught
	 * by the candidate-root comparison. Neither was a forgery under a secure hash - the domain
	 * separation and the final comparison saw to that - but both are work the specification says to
	 * refuse up front.
	 * </p>
	 */
	public static LmsContext GenerateVerifyContext(LmsPublicKeyParameters publicKey, LmsSignature signature) {
		LMSigParameters sigParameters = publicKey.GetSigParameters();
		if (signature.GetParameter().GetType() != sigParameters.GetType()) {
			throw new System.ArgumentException("lms type from lms signature does not match lms type" + " from public key");
		}
		int q = signature.GetQ();
		if (q < 0 || q >= (1 << sigParameters.GetH())) {
			throw new System.ArgumentException("lms leaf number q from lms signature is outside the" + " public key's tree");
		}
		int ots_typecode = publicKey.GetOtsParameters().GetType();
		if (signature.GetOtsSignature().GetType().GetType() != ots_typecode) {
			throw new System.ArgumentException("ots type from lsm signature does not match ots" + " signature type from embedded ots signature");
		}
		LMOtsParameters otsParameters = LMOtsParameters.GetParametersForType(ots_typecode);
		LMOtsPublicKey otsPublicKey = new LMOtsPublicKey(otsParameters, publicKey.GetI(), q, null);
		return otsPublicKey.CreateOtsContext(signature);
	}

	/*
	 * Verify the LMS signature a context from {@link LMSPublicKeyParameters#generateLMSContext(byte[])}
	 * carries over the message absorbed into it (RFC 8554 sec. 5.4.2, Algorithm 6).
	 */
	public static bool VerifySignature(LmsPublicKeyParameters publicKey, LmsContext context) {
		object contextSignature = context.GetSignature();
		// Guaranteed by every route the library has to a verification context, all of which reach
		// LMOtsPublicKey.createOtsContext with a decoded LMS signature. No public path to mis-construction.
		if (!(contextSignature is LmsSignature)) {
			throw new System.InvalidOperationException("context was not created from an LMS signature");
		}
		LmsSignature signature = (LmsSignature)contextSignature;
		LMSigParameters sigParameters = signature.GetParameter();
		byte[][] path = signature.GetY();
		// Kc, the LM-OTS public key the signature computes for itself
		byte[] Kc = context.CalculateKc();
		byte[] I = publicKey.GetI();
		IDigest digest = DigestUtil.GetDigest(sigParameters);
		// The node the walk is at, and the hash it has computed for it: the leaf of the one-time key that
		// signed, then each parent in turn, leaving the root the signature claims.
		// RFC 8554 sec. 5.4.2 step 4: node_num = 2^h + q, tmp = H(I || u32str(node_num) || u16str(D_LEAF) || Kc)
		int node_num = (1 << sigParameters.GetH()) + signature.GetQ();
		byte[] nodeHash = new byte[digest.GetDigestSize()];
		digest.BlockUpdate(I, 0, I.Length);
		LmsUtils.U32str(node_num, digest);
		LmsUtils.U16str(D_LEAF, digest);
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
			LmsUtils.U32str(node_num, digest);
			LmsUtils.U16str(D_INTR, digest);
			digest.BlockUpdate(left, 0, left.Length);
			digest.BlockUpdate(right, 0, right.Length);
			digest.DoFinal(nodeHash, 0);
		}
		return Arrays.ConstantTimeAreEqual(publicKey.GetT1(), nodeHash);
	}

	internal static bool VerifySignature(LmsPublicKeyParameters publicKey, LmsSignature signature, byte[] message) {
		LmsContext context = GenerateVerifyContext(publicKey, signature);
		LmsUtils.ByteArray(message, context);
		return VerifySignature(publicKey, context);
	}

	/*
	 * The context a message is absorbed into before verifying an encoded HSS signature against a
	 * public key: the signature's signed public key chain is decoded and attached, and the context
	 * is for its leaf tree. Consumed by {@link #verifyHSSSignature(HSSPublicKeyParameters, LMSContext)}.
	 *
	 * @throws IllegalStateException if the signature does not decode or its level count does not
	 *                               match the key's.
	 */
	public static LmsContext GenerateHSSVerifyContext(HssPublicKeyParameters publicKey, byte[] signature) {
		HssSignature hssSignature;
		try {
			hssSignature = HssSignature.GetInstance(signature, publicKey.GetL());
		}
		catch (System.IO.IOException e) {
			throw Exceptions.IllegalStateException("cannot parse signature", e);
		}
		LmsSignedPubKey[] signedPubKeys = hssSignature.GetSignedPubKey();
		LmsPublicKeyParameters key;
		if (signedPubKeys.Length != 0) {
			key = signedPubKeys[signedPubKeys.Length - 1].GetPublicKey();
		}
		else {
			key = publicKey.GetLMSPublicKey();
		}
		return GenerateVerifyContext(key, hssSignature.GetSignature()).WithSignedPublicKeys(signedPubKeys);
	}

	/*
	 * Verify the HSS signature a context from {@link #generateHSSVerifyContext} carries over the
	 * message absorbed into it (RFC 8554 sec. 6.3): each chaining signature over the next tree's
	 * public key, then the leaf tree's signature over the message.
	 */
	public static bool VerifyHSSSignature(HssPublicKeyParameters publicKey, LmsContext context) {
		bool passed = true;
		LmsSignedPubKey[] sigKeys = context.GetSignedPubKeys();
		if (sigKeys.Length != publicKey.GetL() - 1) {
			return false;
		}
		LmsPublicKeyParameters key = publicKey.GetLMSPublicKey();
		for (int i = 0; i < sigKeys.Length; i++) {
			LmsSignature sig = sigKeys[i].GetSignature();
			byte[] msg = EncodePublicKey(sigKeys[i].GetPublicKey());
			passed &= VerifySignature(key, sig, msg);
			key = sigKeys[i].GetPublicKey();
		}
		return passed & VerifySignature(key, context);
	}

	//
	// HSS key management (RFC 8554 sec. 6.1).
	//
	/*
	 * @deprecated Use {@link HSSPrivateKeyParameters#generate(HSSKeyGenerationParameters)}.
	 */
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

	/*
	 * Derive the identifier and master seed of the tree below one-time key q of an LMS tree
	 * (the child of leaf q in an HSS hierarchy).
	 *
	 * @return { I of the child tree (16 bytes), master seed of the child tree (n bytes) }.
	 */
	public static byte[][] DeriveChildKey(LMOtsParameters otsParameters, byte[] I, byte[] masterSecret, int q) {
		int n = otsParameters.GetN();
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
