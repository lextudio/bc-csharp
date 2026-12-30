namespace Org.BouncyCastle.Crypto.Signers.SlhDsa;

using Sharpen;

internal partial class Sig_Xmss {
	internal readonly byte[] sig;

	internal readonly byte[][] auth;

	public Sig_Xmss(byte[] sig, byte[][] auth) {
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
