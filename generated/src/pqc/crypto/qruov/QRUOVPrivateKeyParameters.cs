namespace Org.BouncyCastle.Pqc.Crypto.Qruov;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * Lightweight private key parameters for QR-UOV. Wraps the raw encoded private
 * key bytes produced by {@link QRUOVKeyPairGenerator} for the parameter set
 * carried on the superclass.
 */
public partial class QruovPrivateKeyParameters : QruovKeyParameters {
	private readonly byte[] sk;

	public QruovPrivateKeyParameters(QruovParameters @params, byte[] sk) : base(true, @params) {
		if (sk.Length != @params.GetPrivateKeyBytes()) {
			throw new System.ArgumentException("'sk' has invalid length");
		}
		this.sk = Arrays.Clone(sk);
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(sk);
	}

	public virtual byte[] GetPrivateKey() {
		return Arrays.Clone(sk);
	}
}
