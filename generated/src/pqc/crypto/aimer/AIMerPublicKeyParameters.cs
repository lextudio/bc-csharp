namespace Org.BouncyCastle.Pqc.Crypto.Aimer;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * Lightweight public key parameters for AIMer. Wraps the raw encoded public
 * key bytes produced by {@link AIMerKeyPairGenerator} for the parameter set
 * carried on the superclass.
 */
public partial class AIMerPublicKeyParameters : AIMerKeyParameters {
	private readonly byte[] keyData;

	public AIMerPublicKeyParameters(AIMerParameters @params, byte[] keyData) : base(false, @params) {
		// public key
		if (keyData.Length != @params.GetPublicKeyBytes()) {
			throw new System.ArgumentException("'keyData' has invalid length");
		}
		this.keyData = Arrays.Clone(keyData);
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(keyData);
	}
}
