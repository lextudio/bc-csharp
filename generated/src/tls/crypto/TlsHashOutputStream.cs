namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

public partial class TlsHashOutputStream : OutputStream {
	protected TlsHash hash;

	public TlsHashOutputStream(TlsHash hash) {
		this.hash = hash;
	}

	public override void Write(int b) {
		hash.Update(new byte[] { (byte)b }, 0, 1);
	}

	public override void Write(byte[] buf, int off, int len) {
		hash.Update(buf, off, len);
	}
}
