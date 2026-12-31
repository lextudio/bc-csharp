namespace Org.BouncyCastle.Pqc.Crypto.Sphincs;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class SphincsPublicKeyParameters : SphincsKeyParameters {
	private readonly byte[] keyData;

	public SphincsPublicKeyParameters(byte[] keyData) : base(false, null) {
		if (keyData.Length != Sphincs256Config.CRYPTO_PUBLICKEYBYTES) {
			throw new System.ArgumentException("'keyData' has invalid length");
		}
		this.keyData = Arrays.Clone(keyData);
	}

	public SphincsPublicKeyParameters(byte[] keyData, string treeDigest) : base(false, treeDigest) {
		if (keyData.Length != Sphincs256Config.CRYPTO_PUBLICKEYBYTES) {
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
