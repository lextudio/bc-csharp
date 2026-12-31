namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using MPInteger = Org.BouncyCastle.Bcpg.MPInteger;
using OnePassSignaturePacket = Org.BouncyCastle.Bcpg.OnePassSignaturePacket;
using SignaturePacket = Org.BouncyCastle.Bcpg.SignaturePacket;

/// <summary>Generator for old style PGP V3 Signatures.</summary>
public partial class PgpV3SignatureGenerator : PgpDefaultSignatureGenerator {
	private IPgpContentSignerBuilder contentSignerBuilder;

	private IPgpContentSigner contentSigner;

	//    private int              providedKeyAlgorithm = -1;
	/// <summary>Create a signature generator built on the passed in contentSignerBuilder.</summary>
	/// <param name="contentSignerBuilder">builder to produce PGPContentSigner objects for generating signatures.</param>
	public PgpV3SignatureGenerator(IPgpContentSignerBuilder contentSignerBuilder) : base(SignaturePacket.Version3) {
		this.contentSignerBuilder = contentSignerBuilder;
	}

	/// <summary>Initialise the generator for signing.</summary>
	/// <exception cref="PgpException"></exception>
	public virtual void Init(int signatureType, PgpPrivateKey key) {
		if (signatureType == 0xFF) {
			throw new PgpException("Illegal signature type 0xFF provided.");
		}
		contentSigner = contentSignerBuilder.Build(signatureType, key);
		sigOut = contentSigner.OutputStream;
		sigType = contentSigner.GetType();
		ResetTextState();
		//        if (providedKeyAlgorithm >= 0 && providedKeyAlgorithm != contentSigner.getKeyAlgorithm())
		//        {
		//            throw new PGPException("key algorithm mismatch");
		//        }
	}

	/// <summary>Return the one pass header associated with the current signature.</summary>
	/// <returns>PGPOnePassSignature</returns>
	/// <exception cref="PgpException"></exception>
	public virtual PgpOnePassSignature GenerateOnePassVersion(bool isNested) {
		return new PgpOnePassSignature(new OnePassSignaturePacket(sigType, (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(contentSigner.HashAlgorithm), (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(contentSigner.KeyAlgorithm), contentSigner.KeyID, isNested));
	}

	/// <summary>Return a V3 signature object containing the current signature state.</summary>
	/// <returns>PGPSignature</returns>
	/// <exception cref="PgpException"></exception>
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
		if (contentSigner.KeyAlgorithm == IPublicKeyAlgorithmTags.RsaSign || contentSigner.KeyAlgorithm == IPublicKeyAlgorithmTags.RsaGeneral) {
			sigValues = new MPInteger[1];
			sigValues[0] = new MPInteger(new BigInteger(1, contentSigner.Signature));
		}
		else {
			sigValues = PgpUtil.DsaSigToMpi(contentSigner.Signature);
		}
		byte[] digest = contentSigner.Digest;
		byte[] fingerPrint = new byte[2];
		fingerPrint[0] = digest[0];
		fingerPrint[1] = digest[1];
		return new PgpSignature(new SignaturePacket(3, contentSigner.GetType(), contentSigner.KeyID, (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(contentSigner.KeyAlgorithm), (global::Org.BouncyCastle.Bcpg.HashAlgorithmTag)(contentSigner.HashAlgorithm), creationTime * 1000, fingerPrint, sigValues));
	}
}
