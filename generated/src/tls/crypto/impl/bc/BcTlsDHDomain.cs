namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using DHBasicAgreement = Org.BouncyCastle.Crypto.Agreement.DHBasicAgreement;
using DHBasicKeyPairGenerator = Org.BouncyCastle.Crypto.Generators.DHBasicKeyPairGenerator;
using DHGroup = Org.BouncyCastle.Tls.Crypto.DHGroup;
using DHKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.DHKeyGenerationParameters;
using DHParameters = Org.BouncyCastle.Crypto.Parameters.DHParameters;
using DHPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHPrivateKeyParameters;
using DHPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHPublicKeyParameters;
using ITlsAgreement = Org.BouncyCastle.Tls.Crypto.ITlsAgreement;
using TlsDHConfig = Org.BouncyCastle.Tls.Crypto.TlsDHConfig;
using ITlsDHDomain = Org.BouncyCastle.Tls.Crypto.ITlsDHDomain;
using TlsDHUtilities = Org.BouncyCastle.Tls.TlsDHUtilities;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;

/// <summary>
/// BC light-weight support class for Diffie-Hellman key pair generation and key agreement over a specified Diffie-Hellman configuration.
/// </summary>
public partial class BcTlsDHDomain : ITlsDHDomain {
	private static byte[] EncodeValue(DHParameters dh, bool padded, BigInteger x) {
		return padded ? BigIntegers.AsUnsignedByteArray(GetValueLength(dh), x) : BigIntegers.AsUnsignedByteArray(x);
	}

	private static int GetValueLength(DHParameters dh) {
		return (dh.P.BitLength() + 7) / 8;
	}

	public static BcTlsSecret CalculateDHAgreement(BcTlsCrypto crypto, DHPrivateKeyParameters privateKey, DHPublicKeyParameters publicKey, bool padded) {
		DHBasicAgreement basicAgreement = new DHBasicAgreement();
		basicAgreement.Init(privateKey);
		BigInteger agreementValue = basicAgreement.CalculateAgreement(publicKey);
		byte[] secret = EncodeValue(privateKey.Parameters, padded, agreementValue);
		return crypto.AdoptLocalSecret(secret);
	}

	public static DHParameters GetDomainParameters(TlsDHConfig dhConfig) {
		DHGroup dhGroup = TlsDHUtilities.GetDHGroup(dhConfig);
		if (dhGroup == null) {
			throw new System.ArgumentException("No DH configuration provided");
		}
		return new DHParameters(dhGroup.P, dhGroup.G, dhGroup.Q, dhGroup.L);
	}

	protected readonly BcTlsCrypto m_crypto;

	protected readonly DHParameters m_domainParameters;

	protected readonly bool isPadded;

	public BcTlsDHDomain(BcTlsCrypto crypto, TlsDHConfig dhConfig) {
		this.m_crypto = crypto;
		this.m_domainParameters = GetDomainParameters(dhConfig);
		this.isPadded = dhConfig.IsPadded;
	}

	public virtual BcTlsSecret CalculateDHAgreement(DHPrivateKeyParameters privateKey, DHPublicKeyParameters publicKey) {
		return CalculateDHAgreement(m_crypto, privateKey, publicKey, isPadded);
	}

	public virtual ITlsAgreement CreateDH() {
		return new BcTlsDH(this);
	}

	public virtual BigInteger DecodeParameter(byte[] encoding) {
		if (isPadded && GetValueLength(m_domainParameters) != encoding.Length) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		return new BigInteger(1, encoding);
	}

	public virtual DHPublicKeyParameters DecodePublicKey(byte[] encoding) {
		/*
		 * RFC 7919 3. [..] the client MUST verify that dh_Ys is in the range 1 < dh_Ys < dh_p - 1.
		 * If dh_Ys is not in this range, the client MUST terminate the connection with a fatal
		 * handshake_failure(40) alert.
		 */
		try {
			BigInteger y = DecodeParameter(encoding);
			return new DHPublicKeyParameters(y, m_domainParameters);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw new TlsFatalAlert(AlertDescription.handshake_failure, e);
		}
	}

	public virtual byte[] EncodeParameter(BigInteger x) {
		return EncodeValue(m_domainParameters, isPadded, x);
	}

	public virtual byte[] EncodePublicKey(DHPublicKeyParameters publicKey) {
		return EncodeValue(m_domainParameters, true, publicKey.Y);
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		DHBasicKeyPairGenerator keyPairGenerator = new DHBasicKeyPairGenerator();
		keyPairGenerator.Init(new DHKeyGenerationParameters(m_crypto.SecureRandom, m_domainParameters));
		return keyPairGenerator.GenerateKeyPair();
	}
}
