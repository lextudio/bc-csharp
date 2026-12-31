namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class PicnicPrivateKeyParameters : PicnicKeyParameters {
	private readonly byte[] privateKey;

	public PicnicPrivateKeyParameters(PicnicParameters parameters, byte[] skEncoded) : base(true, parameters) {
		privateKey = Arrays.Clone(skEncoded);
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(privateKey);
		}
	}
}
