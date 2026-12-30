namespace Org.BouncyCastle.Pqc.Legacy.Hawk;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * Lightweight public key parameters for Hawk. Wraps the raw encoded public key
 * bytes produced by {@link HawkKeyPairGenerator} for the parameter set carried
 * on the superclass.
 */
public partial class HawkPublicKeyParameters : HawkKeyParameters {
	private readonly byte[] pub;

	public HawkPublicKeyParameters(HawkParameters @params, byte[] input, int inOff, int len) : base(false, @params) {
		if (len != @params.GetPublicKeySize()) {
			throw new System.ArgumentException("'len' does not match public key size");
		}
		this.pub = Arrays.CopyOfRange(input, inOff, inOff + len);
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(pub);
	}
}
