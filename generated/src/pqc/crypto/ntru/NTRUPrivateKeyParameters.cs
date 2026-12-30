namespace Org.BouncyCastle.Pqc.Crypto.Ntru;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * NTRU private key parameter class.
 */
public partial class NtruPrivateKeyParameters : NtruKeyParameters {
	internal readonly byte[] privateKey;

	public NtruPrivateKeyParameters(NtruParameters @params, byte[] key) : base(true, @params) {
		if (key.Length != @params.GetPrivateKeyLength()) {
			throw new System.ArgumentException("'key' has invalid length");
		}
		this.privateKey = Arrays.Clone(key);
	}

	/*
	 * Get private key.
	 *
	 * @return a byte array containing private key
	 */
	public virtual byte[] PrivateKey {
		get {
			return Arrays.Clone(this.privateKey);
		}
	}

	/*
	 * Get the encoding of the private key.
	 *
	 * @return a byte array containing private key
	 */
	public virtual byte[] GetEncoded() {
		return PrivateKey;
	}
}
