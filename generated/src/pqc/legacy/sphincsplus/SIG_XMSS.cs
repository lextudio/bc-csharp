namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;

internal partial class SIG_Xmss {
	internal readonly byte[] sig;

	internal readonly byte[][] auth;

	public SIG_Xmss(byte[] sig, byte[][] auth) {
		this.sig = sig;
		this.auth = auth;
	}

	public virtual byte[] GetWOTSSig() {
		return sig;
	}

	public virtual byte[][] GetXMSSAUTH() {
		return auth;
	}
}
