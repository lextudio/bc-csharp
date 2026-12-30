namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

public partial class TlsMacOutputStream : OutputStream {
	protected TlsMac mac;

	public TlsMacOutputStream(TlsMac mac) {
		this.mac = mac;
	}

	public override void Write(int b) {
		mac.Update(new byte[] { (byte)b }, 0, 1);
	}

	public override void Write(byte[] buf, int off, int len) {
		mac.Update(buf, off, len);
	}
}
