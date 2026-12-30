namespace Org.BouncyCastle.Crypto.EC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECMultiplier = Org.BouncyCastle.Math.EC.Multiplier.ECMultiplier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/*
 * this transforms the original randomness used for an ElGamal encryption by a fixed value.
 */
public partial class ECFixedTransform : IECPairFactorTransform {
	private ECPublicKeyParameters key;

	private BigInteger k;

	public ECFixedTransform(BigInteger k) {
		this.k = k;
	}

	/*
	 * initialise the underlying EC ElGamal engine.
	 *
	 * @param param the necessary EC key parameters.
	 */
	public virtual void Init(ICipherParameters param) {
		if (!(param is ECPublicKeyParameters)) {
			throw new System.ArgumentException("ECPublicKeyParameters are required for fixed transform.");
		}
		this.key = (ECPublicKeyParameters)param;
	}

	/*
	 * Transform an existing cipher text pair using the ElGamal algorithm. Note: it is assumed this
	 * transform has been initialised with the same public key that was used to create the original
	 * cipher text.
	 *
	 * @param cipherText the EC point to process.
	 * @return returns a new ECPair representing the result of the process.
	 */
	public virtual ECPair Transform(ECPair cipherText) {
		if (key == null) {
			throw new System.InvalidOperationException("ECFixedTransform not initialised");
		}
		ECDomainParameters ec = key.Parameters;
		BigInteger n = ec.N;
		ECMultiplier basePointMultiplier = CreateBasePointMultiplier();
		BigInteger k = this.k.Mod(n);
		ECPoint[] gamma_phi = new ECPoint[] { basePointMultiplier.Multiply(ec.G, k).Add(ECAlgorithms.CleanPoint(ec.Curve, cipherText.GetX())), ECAlgorithms.MultiplySecret(key.Q, k, n).Add(ECAlgorithms.CleanPoint(ec.Curve, cipherText.GetY())) };
		ec.Curve.NormalizeAll(gamma_phi);
		return new ECPair(gamma_phi[0], gamma_phi[1]);
	}

	/*
	 * Return the last transform value used by the transform
	 *
	 * @return a BigInteger representing k value.
	 */
	public virtual BigInteger GetTransformValue() {
		return k;
	}

	protected virtual ECMultiplier CreateBasePointMultiplier() {
		return new FixedPointCombMultiplier();
	}
}
