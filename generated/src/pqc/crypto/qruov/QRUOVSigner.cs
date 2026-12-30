namespace Org.BouncyCastle.Pqc.Crypto.Qruov;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMessageSigner = Org.BouncyCastle.Pqc.Crypto.IMessageSigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * QR-UOV signature implementation. Signing outputs the bare signature,
 * {@link QRUOVParameters#getSignatureBytes()} of them, and verification
 * requires exactly that. The reference NIST KAT files record the
 * {@code signature || message} "sm" envelope instead; that is a property of
 * the KAT harness rather than of the signature, and the test rebuilds it.
 */
public partial class QruovSigner : IMessageSigner {
	private SecureRandom random;

	private QruovParameters @params;

	private QruovPublicKeyParameters pubKey;

	private QruovPrivateKeyParameters privKey;

	public virtual void Init(bool forSigning, ICipherParameters param) {
		if (forSigning) {
			pubKey = null;
			if (param is ParametersWithRandom) {
				ParametersWithRandom pr = (ParametersWithRandom)param;
				privKey = (QruovPrivateKeyParameters)pr.Parameters;
				random = pr.Random;
			}
			else {
				privKey = (QruovPrivateKeyParameters)param;
				random = CryptoServicesRegistrar.GetSecureRandom();
			}
			@params = privKey.GetParameters();
		}
		else {
			pubKey = (QruovPublicKeyParameters)param;
			@params = pubKey.GetParameters();
			privKey = null;
			random = null;
		}
	}

	public virtual byte[] GenerateSignature(byte[] message) {
		int seedLen = @params.GetSeedLen();
		int saltLen = @params.GetSaltLen();
		int L = @params.GetL();
		int N = @params.GetBigN();
		QruovEngine engine = new QruovEngine(@params);
		byte[] sk = privKey.GetEncoded();
		long[] pb = new long[] { 0L };
		byte[] seedSk = new byte[seedLen];
		byte[] seedPk = new byte[seedLen];
		engine.RestoreSeed(sk, pb, seedSk);
		engine.RestoreSeed(sk, pb, seedPk);
		byte[] seedY = new byte[seedLen];
		byte[] seedR = new byte[seedLen];
		byte[] seedSol = new byte[seedLen];
		random.NextBytes(seedY);
		random.NextBytes(seedR);
		random.NextBytes(seedSol);
		byte[] sigR = new byte[saltLen];
		byte[][] sigS = Arrays.New<byte>(N, L);
		engine.Sign(seedSk, seedPk, seedY, seedR, seedSol, message, sigR, sigS);
		byte[] sigBytes = new byte[@params.GetSignatureBytes()];
		engine.StoreSignature(sigR, sigS, sigBytes);
		return sigBytes;
	}

	public virtual bool VerifySignature(byte[] message, byte[] signature) {
		// A QR-UOV signature is exactly getSignatureBytes() long, so require
		// that: a shorter buffer would be indexed past its end, and accepting a
		// longer one would make the encoding non-unique - trailing bytes could
		// be added to a valid signature and it would still verify.
		if (signature.Length != @params.GetSignatureBytes()) {
			return false;
		}
		int seedLen = @params.GetSeedLen();
		int saltLen = @params.GetSaltLen();
		int L = @params.GetL();
		int N = @params.GetBigN();
		int m = @params.GetM();
		int M = @params.GetBigM();
		QruovEngine engine = new QruovEngine(@params);
		byte[] pkBytes = pubKey.GetEncoded();
		long[] pb = new long[] { 0L };
		byte[] seedPk = new byte[seedLen];
		engine.RestoreSeed(pkBytes, pb, seedPk);
		byte[][][][] P3 = Arrays.New<byte>(m, M, L, M);
		engine.RestoreP3(pkBytes, pb, P3);
		byte[] sigR = new byte[saltLen];
		byte[][] sigS = Arrays.New<byte>(N, L);
		// an F_q element outside [0, q), or a set padding bit after the last element, is a second
		// encoding of a signature that would otherwise verify - see restoreSignature
		if (!engine.RestoreSignature(signature, sigR, sigS)) {
			return false;
		}
		return engine.Verify(seedPk, P3, message, sigR, sigS);
	}
}
