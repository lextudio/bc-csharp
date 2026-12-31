namespace Org.BouncyCastle.Pqc.Crypto.Newhope;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class NHPublicKeyParameters : AsymmetricKeyParameter {
	internal readonly byte[] pubData;

	public NHPublicKeyParameters(byte[] pubData) : base(false) {
		this.pubData = Arrays.Clone(pubData);
	}

	/// <summary>Return the public key data.</summary>
	/// <value>the public key values.</value>
	public virtual byte[] PubData {
		get {
			return Arrays.Clone(pubData);
		}
	}
}
