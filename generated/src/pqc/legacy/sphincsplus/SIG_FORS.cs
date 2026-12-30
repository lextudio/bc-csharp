namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;

internal partial class SIG_Fors {
	internal readonly byte[][] authPath;

	internal readonly byte[] sk;

	internal SIG_Fors(byte[] sk, byte[][] authPath) {
		this.authPath = authPath;
		this.sk = sk;
	}

	internal virtual byte[] GetSK() {
		return sk;
	}

	public virtual byte[][] GetAuthPath() {
		return authPath;
	}
}
