namespace Org.BouncyCastle.Pqc.Crypto.Qruov;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// Lightweight public key parameters for QR-UOV. Wraps the raw encoded public
/// key bytes produced by <see cref="QruovKeyPairGenerator"/> for the parameter set
/// carried on the superclass.
/// </summary>
public partial class QruovPublicKeyParameters : QruovKeyParameters {
	private readonly byte[] pk;

	public QruovPublicKeyParameters(QruovParameters @params, byte[] pk) : base(false, @params) {
		if (pk.Length != @params.PublicKeyBytes) {
			throw new System.ArgumentException("'pk' has invalid length");
		}
		this.pk = Arrays.Clone(pk);
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(pk);
		}
	}

	public virtual byte[] PublicKey {
		get {
			return Arrays.Clone(pk);
		}
	}
}
