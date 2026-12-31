namespace Org.BouncyCastle.Pqc.Crypto.Uov;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class UovKeyGenerationParameters : KeyGenerationParameters {
	private readonly UovParameters @params;

	public UovKeyGenerationParameters(SecureRandom random, UovParameters @params) : base(random, 256) {
		this.@params = @params;
	}

	public virtual UovParameters Parameters {
		get {
			return @params;
		}
	}
}
