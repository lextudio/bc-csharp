namespace Org.BouncyCastle.Crypto.Io;

using Org.BouncyCastle.Sharpen;
using IMac = Org.BouncyCastle.Crypto.IMac;

public partial class MacInputStream : FilterInputStream {
	protected IMac mac;

	public MacInputStream(InputStream stream, IMac mac) : base(stream) {
		this.mac = mac;
	}

	public override int Read() {
		int b = @in.Read();
		if (b >= 0) {
			mac.Update((byte)b);
		}
		return b;
	}

	public override int ReadInto(byte[] b, int off, int len) {
		int n = @in.ReadInto(b, off, len);
		if (n >= 0) {
			mac.BlockUpdate(b, off, n);
		}
		return n;
	}

	public virtual IMac Mac {
		get {
			return mac;
		}
	}
}
