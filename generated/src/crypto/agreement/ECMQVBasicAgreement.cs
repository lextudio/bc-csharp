namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using IBasicAgreement = Org.BouncyCastle.Crypto.IBasicAgreement;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;
using MqvPrivateParameters = Org.BouncyCastle.Crypto.Parameters.MqvPrivateParameters;
using MqvPublicParameters = Org.BouncyCastle.Crypto.Parameters.MqvPublicParameters;
using Properties = Org.BouncyCastle.Utilities.Properties;

public partial class ECMqvBasicAgreement : IBasicAgreement {
	internal MqvPrivateParameters privParams;

	public virtual void Init(ICipherParameters key) {
		this.privParams = Org.BouncyCastle.Sharpen.NetTypes.WithoutRandom<MqvPrivateParameters>(key);
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("ECMQV", this.privParams.StaticPrivateKey));
	}

	public virtual int FieldSize {
		get {
			return privParams.StaticPrivateKey.Parameters.Curve.FieldElementEncodingLength;
		}
	}

	public virtual BigInteger CalculateAgreement(ICipherParameters pubKey) {
		return CalculateAgreementFieldElement(privParams, (MqvPublicParameters)pubKey).ToBigInteger();
	}

	internal static ECFieldElement CalculateAgreementFieldElement(MqvPrivateParameters privateParams, MqvPublicParameters publicParams) {
		if (Properties.IsOverrideSet("org.bouncycastle.ec.disable_mqv")) {
			throw new System.InvalidOperationException("ECMQV explicitly disabled");
		}
		ECPrivateKeyParameters staticPrivateKey = privateParams.StaticPrivateKey;
		ECDomainParameters parameters = staticPrivateKey.Parameters;
		if (!parameters.Equals(publicParams.StaticPublicKey.Parameters)) {
			throw new System.InvalidOperationException("ECMQV public key components have wrong domain parameters");
		}
		ECPoint agreement = CalculateMqvAgreement(parameters, staticPrivateKey, privateParams.EphemeralPrivateKey, privateParams.EphemeralPublicKey, publicParams.StaticPublicKey, publicParams.EphemeralPublicKey).Normalize();
		if (agreement.IsInfinity) {
			throw new System.InvalidOperationException("Infinity is not a valid agreement value for MQV");
		}
		return agreement.AffineXCoord;
	}

	// The ECMQV Primitive as described in SEC-1, 3.4
	private static ECPoint CalculateMqvAgreement(ECDomainParameters parameters, ECPrivateKeyParameters d1U, ECPrivateKeyParameters d2U, ECPublicKeyParameters Q2U, ECPublicKeyParameters Q1V, ECPublicKeyParameters Q2V) {
		BigInteger n = parameters.N;
		int e = (n.BitLength() + 1) / 2;
		BigInteger powE = IECConstants.One.ShiftLeft(e);
		ECCurve curve = parameters.Curve;
		// The Q2U public key is optional - but will be calculated for us if it wasn't present
		ECPoint q2u = ECAlgorithms.CleanPoint(curve, Q2U.Q);
		ECPoint q1v = ECAlgorithms.CleanPoint(curve, Q1V.Q);
		ECPoint q2v = ECAlgorithms.CleanPoint(curve, Q2V.Q);
		BigInteger x = q2u.AffineXCoord.ToBigInteger();
		BigInteger xBar = x.Mod(powE);
		BigInteger Q2UBar = xBar.SetBit(e);
		BigInteger s = d1U.D.Multiply(Q2UBar).Add(d2U.D).Mod(n);
		BigInteger xPrime = q2v.AffineXCoord.ToBigInteger();
		BigInteger xPrimeBar = xPrime.Mod(powE);
		BigInteger Q2VBar = xPrimeBar.SetBit(e);
		BigInteger hs = parameters.H.Multiply(s).Mod(n);
		/*
		 * Both scalars derive from s, which derives from the private keys, so
		 * ECAlgorithms.sumOfTwoMultiplies (interleaved wNAF) cannot be used here - its timing
		 * depends on them. Two constant-time multiplications and an addition instead; that gives
		 * up Shamir's trick, so this is roughly twice the point arithmetic it was.
		 */
		return ECAlgorithms.SumOfTwoMultipliesSecret(q1v, Q2VBar.Multiply(hs).Mod(n), q2v, hs, n);
	}
}
