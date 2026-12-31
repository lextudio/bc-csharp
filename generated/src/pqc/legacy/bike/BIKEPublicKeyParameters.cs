namespace Org.BouncyCastle.Pqc.Crypto.Bike;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class BikePublicKeyParameters : BikeKeyParameters {
	internal byte[] publicKey;

	/// <summary>Constructor.</summary>
	/// <param name="publicKey">byte</param>
	public BikePublicKeyParameters(BikeParameters @params, byte[] publicKey) : base(false, @params) {
		if (publicKey.Length != @params.RByte) {
			throw new System.ArgumentException("'publicKey' has invalid length");
		}
		this.publicKey = Arrays.Clone(publicKey);
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(publicKey);
		}
	}
}
