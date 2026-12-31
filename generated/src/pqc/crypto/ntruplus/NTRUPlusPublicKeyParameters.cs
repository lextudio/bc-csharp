namespace Org.BouncyCastle.Pqc.Crypto.Ntruplus;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class NtruPlusPublicKeyParameters : NtruPlusKeyParameters {
	private readonly byte[] p;

	public NtruPlusPublicKeyParameters(NtruPlusParameters @params, byte[] p) : base(false, @params) {
		if (p.Length != @params.PublicKeyBytes) {
			throw new System.ArgumentException("'p' has invalid length");
		}
		this.p = Arrays.Clone(p);
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(p);
		}
	}
}
