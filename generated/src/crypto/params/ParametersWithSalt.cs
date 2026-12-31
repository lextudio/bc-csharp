namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>Cipher parameters with a fixed salt value associated with them.</summary>
public partial class ParametersWithSalt : ICipherParameters {
	private byte[] salt;

	private ICipherParameters parameters;

	public ParametersWithSalt(ICipherParameters parameters, byte[] salt) : this(parameters, salt, 0, salt.Length) {
	}

	public ParametersWithSalt(ICipherParameters parameters, byte[] salt, int saltOff, int saltLen) {
		this.salt = new byte[saltLen];
		this.parameters = parameters;
		JavaSystem.Arraycopy(salt, saltOff, this.salt, 0, saltLen);
	}

	public virtual byte[] Salt {
		get {
			return salt;
		}
	}

	public virtual ICipherParameters Parameters {
		get {
			return parameters;
		}
	}
}
