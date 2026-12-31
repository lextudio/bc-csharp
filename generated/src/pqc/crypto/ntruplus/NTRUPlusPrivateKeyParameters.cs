namespace Org.BouncyCastle.Pqc.Crypto.Ntruplus;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class NtruPlusPrivateKeyParameters : NtruPlusKeyParameters {
	private readonly byte[] sk;

	public NtruPlusPrivateKeyParameters(NtruPlusParameters @params, byte[] sk) : base(true, @params) {
		if (sk.Length != @params.SecretKeyBytes) {
			throw new System.ArgumentException("'sk' has invalid length");
		}
		this.sk = Arrays.Clone(sk);
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(sk);
		}
	}
}
