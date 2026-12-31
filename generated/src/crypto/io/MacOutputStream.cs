namespace Org.BouncyCastle.Crypto.Io;

using Org.BouncyCastle.Sharpen;
using IMac = Org.BouncyCastle.Crypto.IMac;

public partial class MacOutputStream : OutputStream {
	protected IMac mac;

	public MacOutputStream(IMac mac) {
		this.mac = mac;
	}

	public override void Write(int b) {
		mac.Update((byte)b);
	}

	public override void Write(byte[] b, int off, int len) {
		mac.BlockUpdate(b, off, len);
	}

	public virtual byte[] Mac {
		get {
			byte[] res = new byte[mac.GetMacSize()];
			mac.DoFinal(res, 0);
			return res;
		}
	}
}
