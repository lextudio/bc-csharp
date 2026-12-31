namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <remarks>Deprecated. Now believed unsafe to use - will be removed in a future release.</remarks>
public partial class CmceKeyGenerationParameters : KeyGenerationParameters {
	private readonly CmceParameters @params;

	public CmceKeyGenerationParameters(SecureRandom random, CmceParameters cmceParameters) : base(random, 256) {
		this.@params = cmceParameters;
	}

	public virtual CmceParameters Parameters {
		get {
			return @params;
		}
	}
}
