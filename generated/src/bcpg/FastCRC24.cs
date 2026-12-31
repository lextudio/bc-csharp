namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

public partial class FastCrc24 : Crc24 {
	private static readonly int[] TABLE0;

	private static readonly int[] TABLE8;

	private static readonly int[] TABLE16;

	/// <summary>Fast CRC-24 implementation using a lookup table to handle multiple bits at a time.</summary>
	/// <remarks>Compare: Sarwate, Dilip V. "Computation of cyclic redundancy checks via table look-up."</remarks>
	public FastCrc24() {
	}

	public override void Update(int b) {
		int index = (b ^ (crc >> 16)) & 255;
		crc = (crc << 8) ^ TABLE0[index];
	}

	public override void Update3(byte[] buf, int off) {
		crc = TABLE16[((sbyte)buf[off + 0] ^ (crc >> 16)) & 255] ^ TABLE8[((sbyte)buf[off + 1] ^ (crc >> 8)) & 255] ^ TABLE0[((sbyte)buf[off + 2] ^ crc) & 255];
	}

	static FastCrc24() {
		{
			int[] table0 = new int[256];
			int[] table8 = new int[256];
			int[] table16 = new int[256];
			int crc = 0x800000;
			for (int i = 1; i < 256; i <<= 1) {
				int carry = ((crc << 8) >> 31) & Crc24.Crc24Poly;
				crc = (crc << 1) ^ carry;
				for (int j = 0; j < i; ++j) {
					table0[i + j] = crc ^ table0[j];
				}
			}
			for (int i = 1; i < 256; ++i) {
				int crc0 = table0[i];
				int crc8 = ((crc0 & 0xFFFF) << 8) ^ table0[(crc0 >> 16) & 255];
				int crc16 = ((crc8 & 0xFFFF) << 8) ^ table0[(crc8 >> 16) & 255];
				table8[i] = crc8;
				table16[i] = crc16;
			}
			TABLE0 = table0;
			TABLE8 = table8;
			TABLE16 = table16;
		}
	}
}
