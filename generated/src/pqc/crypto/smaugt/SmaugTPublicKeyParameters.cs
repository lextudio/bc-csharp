namespace Org.BouncyCastle.Pqc.Crypto.Smaugt;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// Lightweight public key parameters for SMAUG-T. Wraps the raw encoded public
/// key bytes produced by <see cref="SmaugTKeyPairGenerator"/> for the parameter set
/// carried on the superclass.
/// </summary>
public partial class SmaugTPublicKeyParameters : SmaugTKeyParameters {
	private readonly byte[] publicKey;

	public SmaugTPublicKeyParameters(SmaugTParameters @params, byte[] publicKey) : base(false, @params) {
		if (publicKey.Length != @params.GetEngine().GetPublicKeyBytes()) {
			throw new System.ArgumentException("'publicKey' has invalid length");
		}
		this.publicKey = Arrays.Clone(publicKey);
	}

	public virtual byte[] PublicKey {
		get {
			return Arrays.Clone(publicKey);
		}
	}

	public virtual byte[] Encoded {
		get {
			return PublicKey;
		}
	}
}
