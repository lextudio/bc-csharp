namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>An InputStream for a TLS connection.</summary>
internal partial class TlsInputStream : InputStream {
	private readonly TlsProtocol handler;

	internal TlsInputStream(TlsProtocol handler) {
		this.handler = handler;
	}

	public override int Read() {
		byte[] buf = new byte[1];
		int ret = ReadInto(buf, 0, 1);
		return ret <= 0 ? -1 : buf[0] & 0xFF;
	}

	public override int ReadInto(byte[] buf, int off, int len) {
		return handler.ReadApplicationData(buf, off, len);
	}

	public override int Available() {
		return handler.ApplicationDataAvailable;
	}

	public override void Close() {
		handler.Close();
	}
}
