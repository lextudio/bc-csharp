namespace Org.BouncyCastle.Pqc.Crypto.Snova;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class SnovaPublicKeyParameters : AsymmetricKeyParameter {
	private readonly byte[] publicKey;

	private readonly SnovaParameters parameters;

	public SnovaPublicKeyParameters(SnovaParameters parameters, byte[] publicKey) : base(false) {
		if (publicKey.Length != parameters.GetPublicKeyLength()) {
			throw new System.ArgumentException("'publicKey' has invalid length");
		}
		this.publicKey = Arrays.Clone(publicKey);
		this.parameters = parameters;
	}

	public virtual byte[] GetPublicKey() {
		return Arrays.Clone(publicKey);
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(publicKey);
	}

	public virtual SnovaParameters GetParameters() {
		return parameters;
	}
}
