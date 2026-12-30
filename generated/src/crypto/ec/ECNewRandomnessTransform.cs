namespace Org.BouncyCastle.Crypto.EC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECMultiplier = Org.BouncyCastle.Math.EC.Multiplier.ECMultiplier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * this transforms the original randomness used for an ElGamal encryption.
 */
public partial class ECNewRandomnessTransform : IECPairFactorTransform {
	private ECPublicKeyParameters key;

	private SecureRandom random;

	private BigInteger lastK;

	/*
	 * initialise the underlying EC ElGamal engine.
	 *
	 * @param param the necessary EC key parameters.
	 */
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
			this.random = CryptoServicesRegistrar.GetSecureRandom();
		}
	}

	/*
	 * Transform an existing cipher test pair using the ElGamal algorithm. Note: it is assumed this
	 * transform has been initialised with the same public key that was used to create the original
	 * cipher text.
	 *
	 * @param cipherText the EC point to process.
	 * @return returns a new ECPair representing the result of the process.
	 */
	public virtual ECPair Transform(ECPair cipherText) {
		if (key == null) {
			throw new System.InvalidOperationException("ECNewRandomnessTransform not initialised");
		}
		ECDomainParameters ec = key.Parameters;
		BigInteger n = ec.N;
		ECMultiplier basePointMultiplier = CreateBasePointMultiplier();
		BigInteger k = ECUtilities.GenerateK(n, random);
		ECPoint[] gamma_phi = new ECPoint[] { basePointMultiplier.Multiply(ec.G, k).Add(ECAlgorithms.CleanPoint(ec.Curve, cipherText.GetX())), ECAlgorithms.MultiplySecret(key.Q, k, n).Add(ECAlgorithms.CleanPoint(ec.Curve, cipherText.GetY())) };
		ec.Curve.NormalizeAll(gamma_phi);
		lastK = k;
		return new ECPair(gamma_phi[0], gamma_phi[1]);
	}

	/*
	 * Return the last random value generated for a transform
	 *
	 * @return a BigInteger representing the last random value.
	 */
	public virtual BigInteger GetTransformValue() {
		return lastK;
	}

	protected virtual ECMultiplier CreateBasePointMultiplier() {
		return new FixedPointCombMultiplier();
	}
}
