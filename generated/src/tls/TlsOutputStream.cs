namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>An OutputStream for a TLS connection.</summary>
internal partial class TlsOutputStream : OutputStream {
	private readonly TlsProtocol handler;

	internal TlsOutputStream(TlsProtocol handler) {
		this.handler = handler;
	}

	public override void Write(int b) {
		Write(new byte[] { (byte)b }, 0, 1);
	}

	public override void Write(byte[] buf, int off, int len) {
		handler.WriteApplicationData(buf, off, len);
	}

	public override void Close() {
		handler.Close();
	}
}
