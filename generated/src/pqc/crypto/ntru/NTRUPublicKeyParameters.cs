namespace Org.BouncyCastle.Pqc.Crypto.Ntru;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * NTRU public key parameter class.
 */
public partial class NtruPublicKeyParameters : NtruKeyParameters {
	internal readonly byte[] publicKey;

	public NtruPublicKeyParameters(NtruParameters @params, byte[] key) : base(false, @params) {
		if (key.Length != @params.GetPublicKeyLength()) {
			throw new System.ArgumentException("'key' has invalid length");
		}
		this.publicKey = Arrays.Clone(key);
	}

	/*
	 * Get public key.
	 *
	 * @return a byte array containing public key
	 */
	public virtual byte[] PublicKey {
		get {
			return Arrays.Clone(this.publicKey);
		}
	}

	/*
	 * Get the encoding of public key.
	 *
	 * @return a byte array containing public key encoding
	 */
	public virtual byte[] GetEncoded() {
		return PublicKey;
	}
}
