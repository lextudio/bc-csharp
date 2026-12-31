namespace Org.BouncyCastle.Pqc.Crypto.Qruov;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// Lightweight private key parameters for QR-UOV. Wraps the raw encoded private
/// key bytes produced by <see cref="QruovKeyPairGenerator"/> for the parameter set
/// carried on the superclass.
/// </summary>
public partial class QruovPrivateKeyParameters : QruovKeyParameters {
	private readonly byte[] sk;

	public QruovPrivateKeyParameters(QruovParameters @params, byte[] sk) : base(true, @params) {
		if (sk.Length != @params.PrivateKeyBytes) {
			throw new System.ArgumentException("'sk' has invalid length");
		}
		this.sk = Arrays.Clone(sk);
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(sk);
		}
	}

	public virtual byte[] PrivateKey {
		get {
			return Arrays.Clone(sk);
		}
	}
}
