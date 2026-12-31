namespace Org.BouncyCastle.Crypto.EC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using IECMultiplier = Org.BouncyCastle.Math.EC.Multiplier.IECMultiplier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>this transforms the original randomness used for an ElGamal encryption.</summary>
public partial class ECNewRandomnessTransform : IECPairFactorTransform {
	private ECPublicKeyParameters key;

	private SecureRandom random;

	private BigInteger lastK;

	/// <summary>initialise the underlying EC ElGamal engine.</summary>
	/// <param name="param">the necessary EC key parameters.</param>
	public virtual void Init(ICipherParameters param) {
		if (param is ParametersWithRandom) {
			ParametersWithRandom p = (ParametersWithRandom)param;
			if (!(p.Parameters is ECPublicKeyParameters)) {
				throw new System.ArgumentException("ECPublicKeyParameters are required for new randomness transform.");
			}
			this.key = (ECPublicKeyParameters)p.Parameters;
			this.random = p.Random;
		}
		else {
			if (!(param is ECPublicKeyParameters)) {
				throw new System.ArgumentException("ECPublicKeyParameters are required for new randomness transform.");
			}
			this.key = (ECPublicKeyParameters)param;
			this.random = CryptoServicesRegistrar.SecureRandom;
		}
	}

	/// <summary>
	/// Transform an existing cipher test pair using the ElGamal algorithm. Note: it is assumed this
	/// transform has been initialised with the same public key that was used to create the original
	/// cipher text.
	/// </summary>
	/// <param name="cipherText">the EC point to process.</param>
	/// <returns>returns a new ECPair representing the result of the process.</returns>
	public virtual ECPair Transform(ECPair cipherText) {
		if (key == null) {
			throw new System.InvalidOperationException("ECNewRandomnessTransform not initialised");
		}
		ECDomainParameters ec = key.Parameters;
		BigInteger n = ec.N;
		IECMultiplier basePointMultiplier = CreateBasePointMultiplier();
		BigInteger k = ECUtilities.GenerateK(n, random);
		ECPoint[] gamma_phi = new ECPoint[] { basePointMultiplier.Multiply(ec.G, k).Add(ECAlgorithms.CleanPoint(ec.Curve, cipherText.X)), ECAlgorithms.MultiplySecret(key.Q, k, n).Add(ECAlgorithms.CleanPoint(ec.Curve, cipherText.Y)) };
		ec.Curve.NormalizeAll(gamma_phi);
		lastK = k;
		return new ECPair(gamma_phi[0], gamma_phi[1]);
	}

	/// <summary>Return the last random value generated for a transform</summary>
	/// <value>a BigInteger representing the last random value.</value>
	public virtual BigInteger TransformValue {
		get {
			return lastK;
		}
	}

	protected virtual IECMultiplier CreateBasePointMultiplier() {
		return new FixedPointCombMultiplier();
	}
}
