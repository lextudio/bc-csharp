namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class ElGamalKeyGenerationParameters : KeyGenerationParameters {
	private ElGamalParameters @params;

	public ElGamalKeyGenerationParameters(SecureRandom random, ElGamalParameters @params) : base(random, GetStrength(@params)) {
		this.@params = @params;
	}

	public virtual ElGamalParameters Parameters {
		get {
			return @params;
		}
	}

	internal static int GetStrength(ElGamalParameters @params) {
		return @params.L != 0 ? @params.L : @params.P.BitLength();
	}
}
