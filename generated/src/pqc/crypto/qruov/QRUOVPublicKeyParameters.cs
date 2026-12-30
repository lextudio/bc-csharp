namespace Org.BouncyCastle.Pqc.Crypto.Qruov;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * Lightweight public key parameters for QR-UOV. Wraps the raw encoded public
 * key bytes produced by {@link QRUOVKeyPairGenerator} for the parameter set
 * carried on the superclass.
 */
public partial class QruovPublicKeyParameters : QruovKeyParameters {
	private readonly byte[] pk;

	public QruovPublicKeyParameters(QruovParameters @params, byte[] pk) : base(false, @params) {
		if (pk.Length != @params.GetPublicKeyBytes()) {
			throw new System.ArgumentException("'pk' has invalid length");
		}
		this.pk = Arrays.Clone(pk);
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(pk);
	}

	public virtual byte[] GetPublicKey() {
		return Arrays.Clone(pk);
	}
}
