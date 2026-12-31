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

/// <summary>this does your basic ElGamal encryption algorithm using EC</summary>
public partial class ECElGamalEncryptor : IECEncryptor {
	private ECPublicKeyParameters key;

	private SecureRandom random;

	/// <summary>initialise the encryptor.</summary>
	/// <param name="param">the necessary EC key parameters.</param>
	public virtual void Init(ICipherParameters param) {
		if (param is ParametersWithRandom) {
			ParametersWithRandom p = (ParametersWithRandom)param;
			if (!(p.Parameters is ECPublicKeyParameters)) {
				throw new System.ArgumentException("ECPublicKeyParameters are required for encryption.");
			}
			this.key = (ECPublicKeyParameters)p.Parameters;
			this.random = p.Random;
		}
		else {
			if (!(param is ECPublicKeyParameters)) {
				throw new System.ArgumentException("ECPublicKeyParameters are required for encryption.");
			}
			this.key = (ECPublicKeyParameters)param;
			this.random = CryptoServicesRegistrar.SecureRandom;
		}
	}

	/// <summary>Process a single EC point using the basic ElGamal algorithm.</summary>
	/// <param name="point">the EC point to process.</param>
	/// <returns>the result of the Elgamal process.</returns>
	public virtual ECPair Encrypt(ECPoint point) {
		if (key == null) {
			throw new System.InvalidOperationException("ECElGamalEncryptor not initialised");
		}
		ECDomainParameters ec = key.Parameters;
		BigInteger k = ECUtilities.GenerateK(ec.N, random);
		IECMultiplier basePointMultiplier = CreateBasePointMultiplier();
		ECPoint[] gamma_phi = new ECPoint[] { basePointMultiplier.Multiply(ec.G, k), ECAlgorithms.MultiplySecret(key.Q, k, ec.N).Add(ECAlgorithms.CleanPoint(ec.Curve, point)) };
		ec.Curve.NormalizeAll(gamma_phi);
		return new ECPair(gamma_phi[0], gamma_phi[1]);
	}

	protected virtual IECMultiplier CreateBasePointMultiplier() {
		return new FixedPointCombMultiplier();
	}
}
