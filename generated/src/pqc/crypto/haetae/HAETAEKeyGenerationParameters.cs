namespace Org.BouncyCastle.Pqc.Crypto.Haetae;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class HaetaeKeyGenerationParameters : KeyGenerationParameters {
	private readonly HaetaeParameters @params;

	public HaetaeKeyGenerationParameters(SecureRandom random, HaetaeParameters HAETAEParameters) : base(random, 256) {
		this.@params = HAETAEParameters;
	}

	public virtual HaetaeParameters Parameters {
		get {
			return @params;
		}
	}
}
