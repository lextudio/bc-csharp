namespace Org.BouncyCastle.Pqc.Crypto.Ntru;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>NTRU public key parameter class.</summary>
public partial class NtruPublicKeyParameters : NtruKeyParameters {
	internal readonly byte[] publicKey;

	public NtruPublicKeyParameters(NtruParameters @params, byte[] key) : base(false, @params) {
		if (key.Length != @params.GetPublicKeyLength()) {
			throw new System.ArgumentException("'key' has invalid length");
		}
		this.publicKey = Arrays.Clone(key);
	}

	/// <summary>Get public key.</summary>
	/// <returns>a byte array containing public key</returns>
	public virtual byte[] PublicKey {
		get {
			return Arrays.Clone(this.publicKey);
		}
	}

	/// <summary>Get the encoding of public key.</summary>
	/// <value>a byte array containing public key encoding</value>
	public virtual byte[] Encoded {
		get {
			return PublicKey;
		}
	}
}
