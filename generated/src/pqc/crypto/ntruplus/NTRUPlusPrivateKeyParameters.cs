namespace Org.BouncyCastle.Pqc.Crypto.Ntruplus;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class NtruPlusPrivateKeyParameters : NtruPlusKeyParameters {
	private readonly byte[] sk;

	public NtruPlusPrivateKeyParameters(NtruPlusParameters @params, byte[] sk) : base(true, @params) {
		if (sk.Length != @params.GetSecretKeyBytes()) {
			throw new System.ArgumentException("'sk' has invalid length");
		}
		this.sk = Arrays.Clone(sk);
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(sk);
	}
}
