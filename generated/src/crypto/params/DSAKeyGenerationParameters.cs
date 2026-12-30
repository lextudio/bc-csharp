namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class DsaKeyGenerationParameters : KeyGenerationParameters {
	private DsaParameters @params;

	public DsaKeyGenerationParameters(SecureRandom random, DsaParameters @params) : base(random, @params.P.BitLength() - 1) {
		this.@params = @params;
	}

	public virtual DsaParameters Parameters {
		get {
			return @params;
		}
	}
}
