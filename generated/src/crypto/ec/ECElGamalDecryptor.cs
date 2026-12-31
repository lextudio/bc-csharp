namespace Org.BouncyCastle.Crypto.EC;

using Org.BouncyCastle.Sharpen;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>this does your basic decryption ElGamal style using EC</summary>
public partial class ECElGamalDecryptor : IECDecryptor {
	private ECPrivateKeyParameters key;

	/// <summary>initialise the decryptor.</summary>
	/// <param name="param">the necessary EC key parameters.</param>
	public virtual void Init(ICipherParameters param) {
		if (!(param is ECPrivateKeyParameters)) {
			throw new System.ArgumentException("ECPrivateKeyParameters are required for decryption.");
		}
		this.key = (ECPrivateKeyParameters)param;
	}

	/// <summary>Decrypt an EC pair producing the original EC point.</summary>
	/// <param name="pair">the EC point pair to process.</param>
	/// <returns>the result of the Elgamal process.</returns>
	public virtual ECPoint Decrypt(ECPair pair) {
		if (key == null) {
			throw new System.InvalidOperationException("ECElGamalDecryptor not initialised");
		}
		ECCurve curve = key.Parameters.Curve;
		// the ciphertext point is externally supplied and d is the long-term private key:
		// constant-time, not the curve's default wNAF multiplier
		ECPoint tmp = ECAlgorithms.MultiplySecret(ECAlgorithms.CleanPoint(curve, pair.X), key.D, key.Parameters.N);
		return ECAlgorithms.CleanPoint(curve, pair.Y).Subtract(tmp).Normalize();
	}
}
