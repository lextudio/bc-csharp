namespace Org.BouncyCastle.Crypto.Hpke;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <summary>
/// Public (encapsulation) key of one of the ML-KEM / NIST curve hybrid KEMs of
/// draft-irtf-cfrg-concrete-hybrid-kems used with HPKE (<see cref="Hpke.kem_MLKEM768_P256"/>,
/// <see cref="Hpke.kem_MLKEM1024_P384"/>): the ML-KEM encapsulation key followed by the
/// uncompressed curve point, which is also its serialized form.
/// </summary>
public partial class HybridKemPublicKeyParameters : AsymmetricKeyParameter {
	private readonly short kemId;

	private readonly byte[] encoded;

	internal HybridKemPublicKeyParameters(short kemId, byte[] encoded) : base(false) {
		this.kemId = kemId;
		this.encoded = Arrays.Clone(encoded);
	}

	public virtual short KemId {
		get {
			return kemId;
		}
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(encoded);
		}
	}
}
