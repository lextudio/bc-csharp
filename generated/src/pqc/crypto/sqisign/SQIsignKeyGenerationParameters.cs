namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SQIsignKeyGenerationParameters : KeyGenerationParameters {
	private readonly SQIsignParameters @params;

	public SQIsignKeyGenerationParameters(SecureRandom random, SQIsignParameters @params) : base(random, -1) {
		this.@params = @params;
	}

	public virtual SQIsignParameters Parameters {
		get {
			return @params;
		}
	}
}
