namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CmceEngine = Org.BouncyCastle.Crypto.Kems.Cmce.CmceEngine;

/*
 * @deprecated Now believed unsafe to use - will be removed in a future release.
 */
public partial class CmcePublicKeyParameters : CmceKeyParameters {
	internal readonly byte[] publicKey;

	public CmcePublicKeyParameters(CmceParameters @params, byte[] publicKey) : base(false, @params) {
		if (publicKey.Length != CmceEngine.GetInstance(@params).GetPublicKeySize()) {
			throw new System.ArgumentException("'publicKey' has invalid length");
		}
		this.publicKey = Arrays.Clone(publicKey);
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(publicKey);
	}
}
