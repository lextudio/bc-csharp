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
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;

/// <summary>
/// P1363 7.2.1 ECSVDP-DH
///
/// ECSVDP-DH is Elliptic Curve Secret Value Derivation Primitive,
/// Diffie-Hellman version. It is based on the work of [DH76], [Mil86],
/// and [Kob87]. This primitive derives a shared secret value from one
/// party's private key and another party's public key, where both have
/// the same set of EC domain parameters. If two parties correctly
/// execute this primitive, they will produce the same output. This
/// primitive can be invoked by a scheme to derive a shared secret key;
/// specifically, it may be used with the schemes ECKAS-DH1 and
/// DL/ECKAS-DH2. It assumes that the input keys are valid (see also
/// Section 7.2.2).
/// </summary>
public partial class ECDHBasicAgreement : IBasicAgreement {
	private ECPrivateKeyParameters privKey;

	public virtual void Init(ICipherParameters key) {
		this.privKey = Org.BouncyCastle.Sharpen.NetTypes.WithoutRandom<ECPrivateKeyParameters>(key);
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("ECDH", this.privKey));
	}

	public virtual int FieldSize {
		get {
			return privKey.Parameters.Curve.FieldElementEncodingLength;
		}
	}

	public virtual BigInteger CalculateAgreement(ICipherParameters pubKey) {
		return CalculateAgreementFieldElement(privKey, (ECPublicKeyParameters)pubKey).ToBigInteger();
	}

	internal static ECFieldElement CalculateAgreementFieldElement(ECPrivateKeyParameters privateKey, ECPublicKeyParameters publicKey) {
		ECDomainParameters @params = privateKey.Parameters;
		if (!@params.Equals(publicKey.Parameters)) {
			throw new System.InvalidOperationException("ECDH public key has wrong domain parameters");
		}
		// Always perform calculations on the exact curve specified by our private key's parameters
		ECPoint Q = ECAlgorithms.CleanPoint(@params.Curve, publicKey.Q);
		if (Q.IsInfinity) {
			throw new System.InvalidOperationException("Infinity is not a valid public key for ECDH");
		}
		BigInteger d = privateKey.D;
		BigInteger h = @params.H;
		if (!h.Equals(IECConstants.One)) {
			d = @params.HInv.Multiply(d).Mod(@params.N);
			Q = ECAlgorithms.ReferenceMultiply(Q, h);
		}
		// d is the private key: constant-time, not the curve's default wNAF multiplier
		ECPoint P = ECAlgorithms.MultiplySecret(Q, d, @params.N).Normalize();
		if (P.IsInfinity) {
			throw new System.InvalidOperationException("Infinity is not a valid agreement value for ECDH");
		}
		return P.AffineXCoord;
	}
}
