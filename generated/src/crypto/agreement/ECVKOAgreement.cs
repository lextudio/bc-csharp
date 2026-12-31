namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using ParametersWithUkm = Org.BouncyCastle.Crypto.Parameters.ParametersWithUkm;

/// <summary>GOST VKO key agreement class - RFC 7836 Section 4.3</summary>
public partial class ECVkoAgreement {
	private readonly IDigest digest;

	private ECPrivateKeyParameters key;

	private BigInteger ukm;

	public ECVkoAgreement(IDigest digest) {
		this.digest = digest;
	}

	public virtual void Init(ICipherParameters key) {
		ParametersWithUkm p = key as ParametersWithUkm ?? throw new System.ArgumentException("ECVkoAgreement expects ParametersWithUkm");
		ICipherParameters kParam = p.Parameters;
		if (kParam is ParametersWithRandom) {
			kParam = ((ParametersWithRandom)kParam).Parameters;
		}
		this.key = Org.BouncyCastle.Sharpen.NetTypes.WithoutRandom<ECPrivateKeyParameters>(kParam);
		this.ukm = new BigInteger(1, Arrays.Reverse(p.Ukm));
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("ECVKO", this.key));
	}

	public virtual int AgreementSize {
		get {
			return digest.GetDigestSize();
		}
	}

	/// <remarks>Deprecated. Will be removed</remarks>
	public virtual int FieldSize {
		get {
			return key.Parameters.Curve.FieldElementEncodingLength;
		}
	}

	public virtual byte[] CalculateAgreement(ICipherParameters pubKey) {
		ECPublicKeyParameters pub = (ECPublicKeyParameters)pubKey;
		ECDomainParameters @params = key.Parameters;
		if (!@params.Equals(pub.Parameters)) {
			throw new System.InvalidOperationException("ECVKO public key has wrong domain parameters");
		}
		BigInteger hd = @params.H.Multiply(ukm).Multiply(key.D).Mod(@params.N);
		// Always perform calculations on the exact curve specified by our private key's parameters
		ECPoint pubPoint = ECAlgorithms.CleanPoint(@params.Curve, pub.Q);
		if (pubPoint.IsInfinity) {
			throw new System.InvalidOperationException("Infinity is not a valid public key for ECVKO");
		}
		// hd derives from the private key: constant-time, not the curve's default wNAF multiplier
		ECPoint P = ECAlgorithms.MultiplySecret(pubPoint, hd, @params.N).Normalize();
		if (P.IsInfinity) {
			throw new System.InvalidOperationException("Infinity is not a valid agreement value for ECVKO");
		}
		byte[] encoding = P.GetEncoded(false);
		int encodingLength = encoding.Length;
		int feSize = encodingLength / 2;
		Arrays.ReverseInPlace(encoding, encodingLength - feSize * 2, feSize);
		Arrays.ReverseInPlace(encoding, encodingLength - feSize, feSize);
		byte[] rv = new byte[digest.GetDigestSize()];
		digest.BlockUpdate(encoding, encodingLength - feSize * 2, feSize * 2);
		digest.DoFinal(rv, 0);
		return rv;
	}
}
