namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using IBasicAgreement = Org.BouncyCastle.Crypto.IBasicAgreement;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>
/// P1363 7.2.2 ECSVDP-DHC
///
/// ECSVDP-DHC is Elliptic Curve Secret Value Derivation Primitive,
/// Diffie-Hellman version with cofactor multiplication. It is based on
/// the work of [DH76], [Mil86], [Kob87], [LMQ98] and [Kal98a]. This
/// primitive derives a shared secret value from one party's private key
/// and another party's public key, where both have the same set of EC
/// domain parameters. If two parties correctly execute this primitive,
/// they will produce the same output. This primitive can be invoked by a
/// scheme to derive a shared secret key; specifically, it may be used
/// with the schemes ECKAS-DH1 and DL/ECKAS-DH2. It does not assume the
/// validity of the input public key (see also Section 7.2.1).
/// </summary>
/// <remarks>
/// Note: As stated P1363 compatibility mode with ECDH can be preset, and
/// in this case the implementation doesn't have a ECDH compatibility mode
/// (if you want that just use ECDHBasicAgreement and note they both implement
/// BasicAgreement!).
/// </remarks>
public partial class ECDHCBasicAgreement : IBasicAgreement {
	internal ECPrivateKeyParameters key;

	public virtual void Init(ICipherParameters key) {
		this.key = Org.BouncyCastle.Sharpen.NetTypes.WithoutRandom<ECPrivateKeyParameters>(key);
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("ECCDH", this.key));
	}

	public virtual int FieldSize {
		get {
			return key.Parameters.Curve.FieldElementEncodingLength;
		}
	}

	public virtual BigInteger CalculateAgreement(ICipherParameters pubKey) {
		return CalculateAgreementFieldElement(key, (ECPublicKeyParameters)pubKey).ToBigInteger();
	}

	internal static ECFieldElement CalculateAgreementFieldElement(ECPrivateKeyParameters privateKey, ECPublicKeyParameters publicKey) {
		ECDomainParameters @params = privateKey.Parameters;
		if (!@params.Equals(publicKey.Parameters)) {
			throw new System.InvalidOperationException("ECDHC public key has wrong domain parameters");
		}
		BigInteger hd = @params.H.Multiply(privateKey.D).Mod(@params.N);
		// Always perform calculations on the exact curve specified by our private key's parameters
		ECPoint pubPoint = ECAlgorithms.CleanPoint(@params.Curve, publicKey.Q);
		if (pubPoint.IsInfinity) {
			throw new System.InvalidOperationException("Infinity is not a valid public key for ECDHC");
		}
		// hd derives from the private key: constant-time, not the curve's default wNAF multiplier
		ECPoint P = ECAlgorithms.MultiplySecret(pubPoint, hd, @params.N).Normalize();
		if (P.IsInfinity) {
			throw new System.InvalidOperationException("Infinity is not a valid agreement value for ECDHC");
		}
		return P.AffineXCoord;
	}
}
