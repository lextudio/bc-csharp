namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using MPInteger = Org.BouncyCastle.Bcpg.MPInteger;
using OnePassSignaturePacket = Org.BouncyCastle.Bcpg.OnePassSignaturePacket;
using SignaturePacket = Org.BouncyCastle.Bcpg.SignaturePacket;

/*
 * Generator for old style PGP V3 Signatures.
 */
public partial class PgpV3SignatureGenerator : PgpDefaultSignatureGenerator {
	private IPgpContentSignerBuilder contentSignerBuilder;

	private IPgpContentSigner contentSigner;

	//    private int              providedKeyAlgorithm = -1;
	/*
	 * Create a signature generator built on the passed in contentSignerBuilder.
	 *
	 * @param contentSignerBuilder builder to produce PGPContentSigner objects for generating signatures.
	 */
	public PgpV3SignatureGenerator(IPgpContentSignerBuilder contentSignerBuilder) : base(SignaturePacket.Version3) {
		this.contentSignerBuilder = contentSignerBuilder;
	}

	/*
	 * Initialise the generator for signing.
	 *
	 * @param signatureType
	 * @param key
	 * @throws PGPException
	 */
	public virtual void Init(int signatureType, PgpPrivateKey key) {
		if (signatureType == 0xFF) {
			throw new PgpException("Illegal signature type 0xFF provided.");
		}
		contentSigner = contentSignerBuilder.Build(signatureType, key);
		sigOut = contentSigner.GetOutputStream();
		sigType = contentSigner.GetType();
		ResetTextState();
		//        if (providedKeyAlgorithm >= 0 && providedKeyAlgorithm != contentSigner.getKeyAlgorithm())
		//        {
		//            throw new PGPException("key algorithm mismatch");
		//        }
	}

	/*
	 * Return the one pass header associated with the current signature.
	 *
	 * @param isNested
	 * @return PGPOnePassSignature
	 * @throws PGPException
	 */
	public virtual PgpOnePassSignature GenerateOnePassVersion(bool isNested) {
		return new PgpOnePassSignature(new OnePassSignaturePacket(sigType, (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(contentSigner.GetHashAlgorithm()), (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(contentSigner.GetKeyAlgorithm()), contentSigner.GetKeyID(), isNested));
	}

	/*
	 * Return a V3 signature object containing the current signature state.
	 *
	 * @return PGPSignature
	 * @throws PGPException
	 */
	public virtual PgpSignature Generate() {
		long creationTime = (new Date()).GetTime() / 1000;
		ByteArrayOutputStream sOut = new ByteArrayOutputStream();
		sOut.Write(sigType);
		sOut.Write((sbyte)((byte)(creationTime >> 24)));
		sOut.Write((sbyte)((byte)(creationTime >> 16)));
		sOut.Write((sbyte)((byte)(creationTime >> 8)));
		sOut.Write((sbyte)((byte)creationTime));
		byte[] hData = sOut.ToByteArray();
		BlockUpdate(hData, 0, hData.Length);
		MPInteger[] sigValues;
		if (contentSigner.GetKeyAlgorithm() == IPublicKeyAlgorithmTags.RSA_SIGN || contentSigner.GetKeyAlgorithm() == IPublicKeyAlgorithmTags.RSA_GENERAL) {
			sigValues = new MPInteger[1];
			sigValues[0] = new MPInteger(new BigInteger(1, contentSigner.GetSignature()));
		}
		else {
			sigValues = PgpUtil.DsaSigToMpi(contentSigner.GetSignature());
		}
		byte[] digest = contentSigner.GetDigest();
		byte[] fingerPrint = new byte[2];
		fingerPrint[0] = digest[0];
		fingerPrint[1] = digest[1];
		return new PgpSignature(new SignaturePacket(3, contentSigner.GetType(), contentSigner.GetKeyID(), (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(contentSigner.GetKeyAlgorithm()), (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(contentSigner.GetHashAlgorithm()), creationTime * 1000, fingerPrint, sigValues));
	}
}
