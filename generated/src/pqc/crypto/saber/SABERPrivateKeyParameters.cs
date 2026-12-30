namespace Org.BouncyCastle.Pqc.Crypto.Saber;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class SaberPrivateKeyParameters : SaberKeyParameters {
	private byte[] privateKey;

	public SaberPrivateKeyParameters(SaberParameters @params, byte[] privateKey) : base(true, @params) {
		if (privateKey.Length != @params.GetEngine().GetPrivateKeySize()) {
			throw new System.ArgumentException("'privateKey' has invalid length");
		}
		this.privateKey = Arrays.Clone(privateKey);
	}

	public virtual byte[] GetPrivateKey() {
		return Arrays.Clone(privateKey);
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(privateKey);
	}
}
