namespace Org.BouncyCastle.Pqc.Crypto.Newhope;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class NHPrivateKeyParameters : AsymmetricKeyParameter {
	internal readonly short[] secData;

	public NHPrivateKeyParameters(short[] secData) : base(true) {
		this.secData = Arrays.Clone(secData);
	}

	public virtual short[] SecData {
		get {
			return Arrays.Clone(secData);
		}
	}
}
