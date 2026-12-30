namespace Org.BouncyCastle.Crypto.EC;

using Org.BouncyCastle.Sharpen;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/*
 * this does your basic decryption ElGamal style using EC
 */
public partial class ECElGamalDecryptor : IECDecryptor {
	private ECPrivateKeyParameters key;

	/*
	 * initialise the decryptor.
	 *
	 * @param param the necessary EC key parameters.
	 */
	public virtual void Init(ICipherParameters param) {
		if (!(param is ECPrivateKeyParameters)) {
			throw new System.ArgumentException("ECPrivateKeyParameters are required for decryption.");
		}
		this.key = (ECPrivateKeyParameters)param;
	}

	/*
	 * Decrypt an EC pair producing the original EC point.
	 *
	 * @param pair the EC point pair to process.
	 * @return the result of the Elgamal process.
	 */
	public virtual ECPoint Decrypt(ECPair pair) {
		if (key == null) {
			throw new System.InvalidOperationException("ECElGamalDecryptor not initialised");
		}
		ECCurve curve = key.Parameters.Curve;
		// the ciphertext point is externally supplied and d is the long-term private key:
		// constant-time, not the curve's default wNAF multiplier
		ECPoint tmp = ECAlgorithms.MultiplySecret(ECAlgorithms.CleanPoint(curve, pair.GetX()), key.D, key.Parameters.N);
		return ECAlgorithms.CleanPoint(curve, pair.GetY()).Subtract(tmp).Normalize();
	}
}
