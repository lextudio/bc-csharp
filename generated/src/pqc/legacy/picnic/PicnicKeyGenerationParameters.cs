namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class PicnicKeyGenerationParameters : KeyGenerationParameters {
	private readonly PicnicParameters parameters;

	public PicnicKeyGenerationParameters(SecureRandom random, PicnicParameters parameters) : base(random, -1) {
		this.parameters = parameters;
	}

	public virtual PicnicParameters Parameters {
		get {
			return parameters;
		}
	}
}
