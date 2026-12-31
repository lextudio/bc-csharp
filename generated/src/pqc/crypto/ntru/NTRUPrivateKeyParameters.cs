namespace Org.BouncyCastle.Pqc.Crypto.Ntru;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>NTRU private key parameter class.</summary>
public partial class NtruPrivateKeyParameters : NtruKeyParameters {
	internal readonly byte[] privateKey;

	public NtruPrivateKeyParameters(NtruParameters @params, byte[] key) : base(true, @params) {
		if (key.Length != @params.GetPrivateKeyLength()) {
			throw new System.ArgumentException("'key' has invalid length");
		}
		this.privateKey = Arrays.Clone(key);
	}

	/// <summary>Get private key.</summary>
	/// <returns>a byte array containing private key</returns>
	public virtual byte[] PrivateKey {
		get {
			return Arrays.Clone(this.privateKey);
		}
	}

	/// <summary>Get the encoding of the private key.</summary>
	/// <value>a byte array containing private key</value>
	public virtual byte[] Encoded {
		get {
			return PrivateKey;
		}
	}
}
