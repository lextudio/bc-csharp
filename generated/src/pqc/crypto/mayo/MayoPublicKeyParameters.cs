namespace Org.BouncyCastle.Pqc.Crypto.Mayo;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class MayoPublicKeyParameters : MayoKeyParameters {
	private readonly byte[] p;

	public MayoPublicKeyParameters(MayoParameters @params, byte[] p) : base(false, @params) {
		if (p.Length != @params.GetCpkBytes()) {
			throw new System.ArgumentException("'p' has invalid length");
		}
		this.p = Arrays.Clone(p);
	}

	/*
	 * The encoded compact public key, the same bytes as {@link #getEncoded()}. Note the name
	 * predates the encoding: this is the whole cpk - the public seed followed by packed
	 * Upper(P3) - and not a P matrix on its own.
	 *
	 * @deprecated use {@link #getEncoded()} - the name misdescribes what is returned.
	 */
	public virtual byte[] GetP() {
		return GetEncoded();
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(p);
	}
}
