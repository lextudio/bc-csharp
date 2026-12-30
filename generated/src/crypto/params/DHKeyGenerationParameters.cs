namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class DHKeyGenerationParameters : KeyGenerationParameters {
	private DHParameters @params;

	public DHKeyGenerationParameters(SecureRandom random, DHParameters @params) : base(random, GetStrength(@params)) {
		this.@params = @params;
	}

	public virtual DHParameters Parameters {
		get {
			return @params;
		}
	}

	internal static int GetStrength(DHParameters @params) {
		return @params.L != 0 ? @params.L : @params.P.BitLength();
	}
}
