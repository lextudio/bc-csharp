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

/// <summary>this does your basic Elgamal encryption algorithm using EC</summary>
public partial class ECNewPublicKeyTransform : IECPairTransform {
	private ECPublicKeyParameters key;

	private SecureRandom random;

	/// <summary>initialise the EC Elgamal engine.</summary>
	/// <param name="param">the necessary EC key parameters.</param>
	public virtual void Init(ICipherParameters param) {
		if (param is ParametersWithRandom) {
			ParametersWithRandom p = (ParametersWithRandom)param;
			if (!(p.Parameters is ECPublicKeyParameters)) {
				throw new System.ArgumentException("ECPublicKeyParameters are required for new public key transform.");
			}
			this.key = (ECPublicKeyParameters)p.Parameters;
			this.random = p.Random;
		}
		else {
			if (!(param is ECPublicKeyParameters)) {
				throw new System.ArgumentException("ECPublicKeyParameters are required for new public key transform.");
			}
			this.key = (ECPublicKeyParameters)param;
			this.random = CryptoServicesRegistrar.SecureRandom;
		}
	}

	/// <summary>
	/// Transform an existing cipher text pair using the ElGamal algorithm. Note: the input cipherText will
	/// need to be preserved in order to complete the transformation to the new public key.
	/// </summary>
	/// <param name="cipherText">the EC point to process.</param>
	/// <returns>returns a new ECPair representing the result of the process.</returns>
	public virtual ECPair Transform(ECPair cipherText) {
		if (key == null) {
			throw new System.InvalidOperationException("ECNewPublicKeyTransform not initialised");
		}
		ECDomainParameters ec = key.Parameters;
		BigInteger n = ec.N;
		IECMultiplier basePointMultiplier = CreateBasePointMultiplier();
		BigInteger k = ECUtilities.GenerateK(n, random);
		ECPoint[] gamma_phi = new ECPoint[] { basePointMultiplier.Multiply(ec.G, k), ECAlgorithms.MultiplySecret(key.Q, k, n).Add(ECAlgorithms.CleanPoint(ec.Curve, cipherText.Y)) };
		ec.Curve.NormalizeAll(gamma_phi);
		return new ECPair(gamma_phi[0], gamma_phi[1]);
	}

	protected virtual IECMultiplier CreateBasePointMultiplier() {
		return new FixedPointCombMultiplier();
	}
}
