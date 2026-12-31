namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using Pkcs1Encoding = Org.BouncyCastle.Crypto.Encodings.Pkcs1Encoding;
using RsaBlindedEngine = Org.BouncyCastle.Crypto.Engines.RsaBlindedEngine;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using ITlsEncryptor = Org.BouncyCastle.Tls.Crypto.ITlsEncryptor;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;

internal sealed partial class BcTlsRsaEncryptor : ITlsEncryptor {
	private static RsaKeyParameters CheckPublicKey(RsaKeyParameters pubKeyRSA) {
		if (null == pubKeyRSA || pubKeyRSA.IsPrivate) {
			throw new System.ArgumentException("No public RSA key provided");
		}
		return pubKeyRSA;
	}

	private readonly BcTlsCrypto m_crypto;

	private readonly RsaKeyParameters pubKeyRSA;

	internal BcTlsRsaEncryptor(BcTlsCrypto crypto, RsaKeyParameters pubKeyRSA) {
		this.m_crypto = crypto;
		this.pubKeyRSA = CheckPublicKey(pubKeyRSA);
	}

	public byte[] Encrypt(byte[] input, int inOff, int length) {
		try {
			Pkcs1Encoding encoding = new Pkcs1Encoding(new RsaBlindedEngine());
			encoding.Init(true, new ParametersWithRandom(pubKeyRSA, m_crypto.SecureRandom));
			return encoding.ProcessBlock(input, inOff, length);
		}
		catch (InvalidCipherTextException e) {
			/*
			 * This should never happen, only during decryption.
			 */
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
	}
}
