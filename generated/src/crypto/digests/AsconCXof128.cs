namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>Ascon-CXOF128 was introduced in NIST Special Publication (SP) 800-232</summary>
/// <remarks>
/// Additional details and the specification can be found in:
/// <see href="https://csrc.nist.gov/pubs/sp/800/232/final">NIST SP 800-232
/// Ascon-Based Lightweight Cryptography Standards for Constrained Devices</see>.
/// For reference source code and implementation details, please see:
/// <see href="https://github.com/ascon/ascon-c">Reference, highly optimized, masked C and
/// ASM implementations of Ascon (NIST SP 800-232)</see>.
/// </remarks>
public partial class AsconCXof128 : AsconXofBase {
	private readonly long z0;

	private readonly long z1;

	private readonly long z2;

	private readonly long z3;

	private readonly long z4;

	public AsconCXof128() : this(new byte[0], 0, 0) {
	}

	public AsconCXof128(byte[] s) : this(s, 0, s.Length) {
	}

	public AsconCXof128(byte[] s, int off, int len) {
		algorithmName = "Ascon-CXOF128";
		EnsureSufficientInputBuffer(s, off, len);
		if (len > 256) {
			throw new DataLengthException("customized string is too long");
		}
		InitState(s, off, len);
		// NOTE: Cache the initialized state
		z0 = p.x0;
		z1 = p.x1;
		z2 = p.x2;
		z3 = p.x3;
		z4 = p.x4;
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
		p.Set(z0, z1, z2, z3, z4);
	}

	private void InitState(byte[] z, int zOff, int zLen) {
		if (zLen == 0) {
			p.Set(0x500cccc894e3c9e8L, 0x5bed06f28f71248dL, 0x3b03a0f930afd512L, 0x112ef093aa5c698bL, 0x00c8356340a347f0L);
		}
		else {
			p.Set(0x675527c2a0e8de03L, 0x43d12d7dc0377bbcL, unchecked((long)0xe9901dec426e81b5UL), 0x2ab14907720780b6L, unchecked((long)0x8f3f1d02d432bc46UL));
			p.x0 ^= ((long)zLen) << 3;
			p.P(12);
			BlockUpdate(z, zOff, zLen);
			PadAndAbsorb();
		}
		base.Reset();
	}
}
