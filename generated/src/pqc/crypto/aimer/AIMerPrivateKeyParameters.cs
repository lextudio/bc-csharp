namespace Org.BouncyCastle.Pqc.Crypto.Aimer;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// Lightweight private key parameters for AIMer. Wraps the raw encoded private
/// key bytes produced by <see cref="AIMerKeyPairGenerator"/> for the parameter set
/// carried on the superclass.
/// </summary>
public partial class AIMerPrivateKeyParameters : AIMerKeyParameters {
	private readonly byte[] keyData;

	public AIMerPrivateKeyParameters(AIMerParameters @params, byte[] keyData) : base(true, @params) {
		if (keyData.Length != @params.SecretKeyBytes) {
			throw new System.ArgumentException("'keyData' has invalid length");
		}
		this.keyData = Arrays.Clone(keyData);
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(keyData);
		}
	}
}
