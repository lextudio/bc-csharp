namespace Org.BouncyCastle.Pqc.Crypto.Hqc;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class HqcPublicKeyParameters : HqcKeyParameters {
	private readonly byte[] pk;

	public HqcPublicKeyParameters(HqcParameters @params, byte[] pk) : base(false, @params ?? throw new System.ArgumentNullException(nameof(@params))) {
		if (pk == null) {
			throw new System.ArgumentNullException(nameof(pk));
		}
		if (pk.Length != @params.PublicKeyBytes) {
			throw new System.ArgumentException("'pk' has invalid length");
		}
		this.pk = Arrays.Clone(pk);
	}

	public virtual byte[] PublicKey {
		get {
			return Arrays.Clone(pk);
		}
	}

	public virtual byte[] Encoded {
		get {
			return PublicKey;
		}
	}
}
