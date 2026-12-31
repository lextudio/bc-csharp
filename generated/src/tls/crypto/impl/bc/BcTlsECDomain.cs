namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using CustomNamedCurves = Org.BouncyCastle.Crypto.EC.CustomNamedCurves;
using ECDHRawAgreement = Org.BouncyCastle.Crypto.Agreement.ECDHRawAgreement;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.ECKeyGenerationParameters;
using ECKeyPairGenerator = Org.BouncyCastle.Crypto.Generators.ECKeyPairGenerator;
using ECNamedCurveTable = Org.BouncyCastle.Asn1.X9.ECNamedCurveTable;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using NamedGroup = Org.BouncyCastle.Tls.NamedGroup;
using ITlsAgreement = Org.BouncyCastle.Tls.Crypto.ITlsAgreement;
using TlsECConfig = Org.BouncyCastle.Tls.Crypto.TlsECConfig;
using ITlsECDomain = Org.BouncyCastle.Tls.Crypto.ITlsECDomain;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

/// <summary>EC domain class for generating key pairs and performing key agreement.</summary>
public partial class BcTlsECDomain : ITlsECDomain {
	public static BcTlsSecret CalculateECDHAgreement(BcTlsCrypto crypto, ECPrivateKeyParameters privateKey, ECPublicKeyParameters publicKey) {
		/*
		 * RFC 4492 5.10. Note that this octet string (Z in IEEE 1363 terminology) as output by
		 * FE2OSP, the Field Element to Octet String Conversion Primitive, has constant length for
		 * any given field; leading zeros found in this octet string MUST NOT be truncated.
		 */
		ECDHRawAgreement agreement = new ECDHRawAgreement();
		agreement.Init(privateKey);
		byte[] secret = new byte[agreement.AgreementSize];
		agreement.CalculateAgreement(publicKey, secret, 0);
		return crypto.AdoptLocalSecret(secret);
	}

	public static ECDomainParameters GetDomainParameters(TlsECConfig ecConfig) {
		ECDomainParameters parameters = GetDomainParameters(ecConfig.NamedGroup);
		if (parameters == null) {
			throw new System.ArgumentException("No EC configuration provided");
		}
		return parameters;
	}

	public static ECDomainParameters GetDomainParameters(int namedGroup) {
		if (!NamedGroup.RefersToASpecificCurve(namedGroup)) {
			return null;
		}
		// Parameters are lazily created the first time a particular curve is accessed
		string curveName = NamedGroup.GetCurveName(namedGroup);
		X9ECParameters ecP = CustomNamedCurves.GetByName(curveName);
		if (ecP == null) {
			ecP = ECNamedCurveTable.GetByName(curveName);
			if (ecP == null) {
				return null;
			}
		}
		// It's a bit inefficient to do this conversion every time
		return new ECDomainParameters(ecP.Curve, ecP.G, ecP.N, ecP.H, ecP.GetSeed());
	}

	protected readonly BcTlsCrypto m_crypto;

	protected readonly ECDomainParameters m_domainParameters;

	public BcTlsECDomain(BcTlsCrypto crypto, TlsECConfig ecConfig) {
		this.m_crypto = crypto;
		this.m_domainParameters = GetDomainParameters(ecConfig);
	}

	public virtual BcTlsSecret CalculateECDHAgreement(ECPrivateKeyParameters privateKey, ECPublicKeyParameters publicKey) {
		return CalculateECDHAgreement(m_crypto, privateKey, publicKey);
	}

	public virtual ITlsAgreement CreateECDH() {
		return new BcTlsECDH(this);
	}

	public virtual ECPoint DecodePoint(byte[] encoding) {
		return m_domainParameters.Curve.DecodePoint(encoding);
	}

	public virtual ECPublicKeyParameters DecodePublicKey(byte[] encoding) {
		try {
			ECPoint point = DecodePoint(encoding);
			return new ECPublicKeyParameters(point, m_domainParameters);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter, e);
		}
	}

	public virtual byte[] EncodePoint(ECPoint point) {
		return point.GetEncoded(false);
	}

	public virtual byte[] EncodePublicKey(ECPublicKeyParameters publicKey) {
		return EncodePoint(publicKey.Q);
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		ECKeyPairGenerator keyPairGenerator = new ECKeyPairGenerator();
		keyPairGenerator.Init(new ECKeyGenerationParameters(m_domainParameters, m_crypto.SecureRandom));
		return keyPairGenerator.GenerateKeyPair();
	}
}
