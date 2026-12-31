namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>Ascon-Hash256 was introduced in NIST Special Publication (SP) 800-232</summary>
/// <remarks>
/// Additional details and the specification can be found in:
/// <see href="https://csrc.nist.gov/pubs/sp/800/232/final">NIST SP 800-232
/// Ascon-Based Lightweight Cryptography Standards for Constrained Devices</see>.
/// For reference source code and implementation details, please see:
/// <see href="https://github.com/ascon/ascon-c">Reference, highly optimized, masked C and
/// ASM implementations of Ascon (NIST SP 800-232)</see>.
/// </remarks>
public partial class AsconHash256 : AsconBaseDigest {
	public AsconHash256() {
		algorithmName = "Ascon-Hash256";
		Reset();
	}

	protected override long Pad(int i) {
		return 0x01L << (i << 3);
	}

	protected override long LoadBytes(byte[] bytes, int inOff) {
		return Pack.LittleEndianToLong(bytes, inOff);
	}

	protected override long LoadBytes(byte[] bytes, int inOff, int n) {
		return n <= 0 ? 0L : Pack.LittleEndianToLong_Low(bytes, inOff, n);
	}

	protected override void SetBytes(long w, byte[] bytes, int inOff) {
		Pack.LongToLittleEndian(w, bytes, inOff);
	}

	protected override void SetBytes(long w, byte[] bytes, int inOff, int n) {
		if (n > 0) {
			Pack.LongToLittleEndian_Low(w, bytes, inOff, n);
		}
	}

	public override void Reset() {
		base.Reset();
		/* initialize */
		p.Set(-7269279749984954751L, 5459383224871899602L, -5880230600644446182L, 4359436768738168243L, 1899470422303676269L);
	}
}
