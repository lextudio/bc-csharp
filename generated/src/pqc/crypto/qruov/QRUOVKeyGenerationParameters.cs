namespace Org.BouncyCastle.Pqc.Crypto.Qruov;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class QruovKeyGenerationParameters : KeyGenerationParameters {
	private readonly QruovParameters @params;

	public QruovKeyGenerationParameters(SecureRandom random, QruovParameters qruovParameters) : base(random, 256) {
		this.@params = qruovParameters;
	}

	public virtual QruovParameters Parameters {
		get {
			return @params;
		}
	}
}
