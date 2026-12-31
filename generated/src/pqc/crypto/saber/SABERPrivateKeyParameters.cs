namespace Org.BouncyCastle.Pqc.Crypto.Saber;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class SaberPrivateKeyParameters : SaberKeyParameters {
	private byte[] privateKey;

	public SaberPrivateKeyParameters(SaberParameters @params, byte[] privateKey) : base(true, @params) {
		if (privateKey.Length != @params.Engine.PrivateKeySize) {
			throw new System.ArgumentException("'privateKey' has invalid length");
		}
		this.privateKey = Arrays.Clone(privateKey);
	}

	public virtual byte[] PrivateKey {
		get {
			return Arrays.Clone(privateKey);
		}
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(privateKey);
		}
	}
}
