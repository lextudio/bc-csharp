namespace Org.BouncyCastle.Pqc.Crypto.Newhope;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class NHPublicKeyParameters : AsymmetricKeyParameter {
	internal readonly byte[] pubData;

	public NHPublicKeyParameters(byte[] pubData) : base(false) {
		this.pubData = Arrays.Clone(pubData);
	}

	/*
	 * Return the public key data.
	 *
	 * @return the public key values.
	 */
	public virtual byte[] GetPubData() {
		return Arrays.Clone(pubData);
	}
}
