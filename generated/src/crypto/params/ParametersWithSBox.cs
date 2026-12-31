namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

public partial class ParametersWithSBox : ICipherParameters {
	private ICipherParameters parameters;

	private byte[] sBox;

	public ParametersWithSBox(ICipherParameters parameters, byte[] sBox) {
		this.parameters = parameters;
		this.sBox = sBox;
	}

	public virtual byte[] SBox {
		get {
			return sBox;
		}
	}

	public virtual ICipherParameters Parameters {
		get {
			return parameters;
		}
	}
}
