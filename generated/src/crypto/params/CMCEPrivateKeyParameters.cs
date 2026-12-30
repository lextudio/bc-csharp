namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CmceEngine = Org.BouncyCastle.Crypto.Kems.Cmce.CmceEngine;

/*
 * @deprecated Now believed unsafe to use - will be removed in a future release.
 */
public partial class CmcePrivateKeyParameters : CmceKeyParameters, Destroyable {
	internal readonly byte[] privateKey;

	private volatile bool destroyed;

	public CmcePrivateKeyParameters(CmceParameters @params, byte[] privateKey) : base(true, @params) {
		if (privateKey.Length != CmceEngine.GetInstance(@params).GetPrivateKeySize()) {
			throw new System.ArgumentException("'privateKey' has invalid length");
		}
		this.privateKey = Arrays.Clone(privateKey);
	}

	public virtual byte[] GetEncoded() {
		return CloneWithCheck(privateKey);
	}

	/*
	 * Zeroize the secret key material held by this object.
	 */
	public virtual void Destroy() {
		lock (this) {
			if (!destroyed) {
				destroyed = true;
				Arrays.Clear(privateKey);
			}
		}
	}

	public virtual bool IsDestroyed() {
		return destroyed;
	}

	private byte[] CloneWithCheck(byte[] fieldValue) {
		byte[] rv = Arrays.Clone(fieldValue);
		if (destroyed) {
			throw new System.InvalidOperationException("key destroyed");
		}
		return rv;
	}
}
