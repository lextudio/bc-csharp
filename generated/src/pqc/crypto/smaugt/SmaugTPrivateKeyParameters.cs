namespace Org.BouncyCastle.Pqc.Crypto.Smaugt;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// Lightweight private key parameters for SMAUG-T. Wraps the raw encoded
/// private key bytes produced by <see cref="SmaugTKeyPairGenerator"/> for the
/// parameter set carried on the superclass.
/// </summary>
public partial class SmaugTPrivateKeyParameters : SmaugTKeyParameters {
	private readonly byte[] privateKey;

	public SmaugTPrivateKeyParameters(SmaugTParameters @params, byte[] privateKey) : base(true, @params) {
		if (privateKey.Length != @params.GetEngine().GetKemSecretKeyBytes()) {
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
