namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IStagedAgreement = Org.BouncyCastle.Crypto.IStagedAgreement;

public partial class ECDHCStagedAgreement : IStagedAgreement {
	internal ECPrivateKeyParameters key;

	public virtual void Init(ICipherParameters key) {
		this.key = (ECPrivateKeyParameters)key;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("ECCDH", this.key));
	}

	public virtual int FieldSize {
		get {
			return key.Parameters.Curve.FieldElementEncodingLength;
		}
	}

	public virtual AsymmetricKeyParameter CalculateStage(ICipherParameters pubKey) {
		ECPoint P = CalculateNextPoint((ECPublicKeyParameters)pubKey);
		return new ECPublicKeyParameters(P, key.Parameters);
	}

	public virtual BigInteger CalculateAgreement(ICipherParameters pubKey) {
		ECPoint P = CalculateNextPoint((ECPublicKeyParameters)pubKey);
		return P.AffineXCoord.ToBigInteger();
	}

	private ECPoint CalculateNextPoint(ECPublicKeyParameters pubKey) {
		ECPublicKeyParameters pub = pubKey;
		ECDomainParameters @params = key.Parameters;
		if (!@params.Equals(pub.Parameters)) {
			throw new System.InvalidOperationException("ECDHC public key has wrong domain parameters");
		}
		BigInteger hd = @params.H.Multiply(key.D).Mod(@params.N);
		// Always perform calculations on the exact curve specified by our private key's parameters
		ECPoint pubPoint = ECAlgorithms.CleanPoint(@params.Curve, pub.Q);
		if (pubPoint.IsInfinity) {
			throw new System.InvalidOperationException("Infinity is not a valid public key for ECDHC");
		}
		// hd derives from the private key: constant-time, not the curve's default wNAF multiplier
		ECPoint P = ECAlgorithms.MultiplySecret(pubPoint, hd, @params.N).Normalize();
		if (P.IsInfinity) {
			throw new System.InvalidOperationException("Infinity is not a valid agreement value for ECDHC");
		}
		return P;
	}
}
