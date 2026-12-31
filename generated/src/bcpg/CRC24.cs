namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

public partial class Crc24 {
	protected const int Crc24Init = 0x0b704ce;

	protected const int Crc24Poly = 0x1864cfb;

	protected int crc = Crc24Init;

	/// <summary>
	/// Default, iterative CRC-24 implementation as described in RFC4880.
	/// This implementation mimics the use of a feedback shift register in software.
	/// </summary>
	/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-6.1"/>
	public Crc24() {
	}

	public virtual void Update(int b) {
		crc ^= b << 16;
		for (int i = 0; i < 8; i++) {
			int carry = ((crc << 8) >> 31) & Crc24Poly;
			crc = (crc << 1) ^ carry;
		}
	}

	public virtual void Update3(byte[] buf, int off) {
		Update(buf[off + 0] & 0xFF);
		Update(buf[off + 1] & 0xFF);
		Update(buf[off + 2] & 0xFF);
	}

	public virtual int Value {
		get {
			return crc & 0xFFFFFF;
		}
	}

	public virtual void Reset() {
		crc = Crc24Init;
	}
}
