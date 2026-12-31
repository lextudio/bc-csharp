namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class PicnicPublicKeyParameters : PicnicKeyParameters {
	private readonly byte[] publicKey;

	//    public picnicPublicKeyParameters(picnicParameters parameters, byte[] ptEncoded, byte[] ctEncoded)
	public PicnicPublicKeyParameters(PicnicParameters parameters, byte[] pkEncoded) : base(false, parameters) {
		publicKey = Arrays.Clone(pkEncoded);
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(publicKey);
		}
	}
}
