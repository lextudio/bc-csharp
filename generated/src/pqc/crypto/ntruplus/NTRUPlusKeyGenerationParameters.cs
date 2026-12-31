namespace Org.BouncyCastle.Pqc.Crypto.Ntruplus;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class NtruPlusKeyGenerationParameters : KeyGenerationParameters {
	private readonly NtruPlusParameters @params;

	public NtruPlusKeyGenerationParameters(SecureRandom random, NtruPlusParameters mayoParameters) : base(random, 256) {
		this.@params = mayoParameters;
	}

	public virtual NtruPlusParameters Parameters {
		get {
			return @params;
		}
	}
}
