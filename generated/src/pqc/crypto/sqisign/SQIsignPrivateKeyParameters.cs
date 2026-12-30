namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class SQIsignPrivateKeyParameters : AsymmetricKeyParameter {
	private readonly byte[] privateKey;

	private readonly SQIsignParameters parameters;

	public SQIsignPrivateKeyParameters(SQIsignParameters parameters, byte[] privateKey) : base(true) {
		if (privateKey.Length != parameters.GetPrivateKeyLength()) {
			throw new System.ArgumentException("'privateKey' has invalid length");
		}
		this.privateKey = Arrays.Clone(privateKey);
		this.parameters = parameters;
	}

	public virtual byte[] GetPrivateKey() {
		return Arrays.Clone(privateKey);
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(privateKey);
	}

	public virtual SQIsignParameters GetParameters() {
		return parameters;
	}
}
