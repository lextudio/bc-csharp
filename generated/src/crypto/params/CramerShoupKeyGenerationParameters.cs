namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class CramerShoupKeyGenerationParameters : KeyGenerationParameters {
	private CramerShoupParameters @params;

	public CramerShoupKeyGenerationParameters(SecureRandom random, CramerShoupParameters @params) : base(random, GetStrength(@params)) {
		this.@params = @params;
	}

	public virtual CramerShoupParameters Parameters {
		get {
			return @params;
		}
	}

	internal static int GetStrength(CramerShoupParameters @params) {
		return @params.P.BitLength();
	}
}
