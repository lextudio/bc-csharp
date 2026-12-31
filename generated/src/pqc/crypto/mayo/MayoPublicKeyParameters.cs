namespace Org.BouncyCastle.Pqc.Crypto.Mayo;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class MayoPublicKeyParameters : MayoKeyParameters {
	private readonly byte[] p;

	public MayoPublicKeyParameters(MayoParameters @params, byte[] p) : base(false, @params) {
		if (p.Length != @params.CpkBytes) {
			throw new System.ArgumentException("'p' has invalid length");
		}
		this.p = Arrays.Clone(p);
	}

	/// <summary>
	/// The encoded compact public key, the same bytes as <see cref="MayoPublicKeyParameters.Encoded"/>. Note the name
	/// predates the encoding: this is the whole cpk - the public seed followed by packed
	/// Upper(P3) - and not a P matrix on its own.
	/// </summary>
	/// <remarks>
	/// Deprecated. use <see cref="MayoPublicKeyParameters.Encoded"/> - the name misdescribes what is returned.
	/// </remarks>
	public virtual byte[] P {
		get {
			return Encoded;
		}
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(p);
		}
	}
}
