namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

public partial class ParametersWithID : ICipherParameters {
	private ICipherParameters parameters;

	private byte[] id;

	public ParametersWithID(ICipherParameters parameters, byte[] id) {
		this.parameters = parameters;
		this.id = id;
	}

	public virtual byte[] ID {
		get {
			return id;
		}
	}

	public virtual ICipherParameters Parameters {
		get {
			return parameters;
		}
	}
}
