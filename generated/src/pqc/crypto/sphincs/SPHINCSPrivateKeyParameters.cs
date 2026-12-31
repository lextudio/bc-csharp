namespace Org.BouncyCastle.Pqc.Crypto.Sphincs;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class SphincsPrivateKeyParameters : SphincsKeyParameters {
	private readonly byte[] keyData;

	public SphincsPrivateKeyParameters(byte[] keyData) : base(true, null) {
		if (keyData.Length != Sphincs256Config.CRYPTO_SECRETKEYBYTES) {
			throw new System.ArgumentException("'keyData' has invalid length");
		}
		this.keyData = Arrays.Clone(keyData);
	}

	public SphincsPrivateKeyParameters(byte[] keyData, string treeDigest) : base(true, treeDigest) {
		if (keyData.Length != Sphincs256Config.CRYPTO_SECRETKEYBYTES) {
			throw new System.ArgumentException("'keyData' has invalid length");
		}
		this.keyData = Arrays.Clone(keyData);
	}

	public virtual byte[] KeyData {
		get {
			return Arrays.Clone(keyData);
		}
	}
}
