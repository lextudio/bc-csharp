namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SlhDsaKeyGenerationParameters : KeyGenerationParameters {
	private readonly SlhDsaParameters parameters;

	public SlhDsaKeyGenerationParameters(SecureRandom random, SlhDsaParameters parameters) : base(random, -1) {
		this.parameters = parameters;
	}

	public virtual SlhDsaParameters Parameters {
		get {
			return parameters;
		}
	}
}
