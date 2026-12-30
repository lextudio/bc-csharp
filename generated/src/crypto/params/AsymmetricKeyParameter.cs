namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial class AsymmetricKeyParameter : ICipherParameters {
	internal bool privateKey;

	public AsymmetricKeyParameter(bool privateKey) {
		this.privateKey = privateKey;
	}

	public virtual bool IsPrivate {
		get {
			return privateKey;
		}
	}
}
