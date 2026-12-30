namespace Org.BouncyCastle.Pqc.Crypto.Saber;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class SaberPublicKeyParameters : SaberKeyParameters {
	private readonly byte[] publicKey;

	public SaberPublicKeyParameters(SaberParameters @params, byte[] publicKey) : base(false, @params) {
		if (publicKey.Length != @params.GetEngine().GetPublicKeySize()) {
			throw new System.ArgumentException("'publicKey' has invalid length");
		}
		this.publicKey = Arrays.Clone(publicKey);
	}

	public virtual byte[] GetPublicKey() {
		return Arrays.Clone(publicKey);
	}

	public virtual byte[] GetEncoded() {
		return GetPublicKey();
	}
}
