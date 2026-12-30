namespace Org.BouncyCastle.Pqc.Crypto.Bike;

using Org.BouncyCastle.Sharpen;
using IXof = Org.BouncyCastle.Crypto.IXof;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

internal partial class BikeUtilities {
	internal static int GetHammingWeight(byte[] bytes) {
		int hammingWeight = 0;
		for (int i = 0; i < bytes.Length; i++) {
			hammingWeight += (sbyte)bytes[i];
		}
		return hammingWeight;
	}

	internal static void FromBitArrayToByteArray(byte[] @out, byte[] @in, int inOff, int inLen) {
		int count = 0;
		int pos = 0;
		long len = inLen;
		while (count < len) {
			if (count + 8 >= inLen) {
				// last set of bits cannot have enough 8 bits
				int b = (sbyte)@in[inOff + count];
				for (int j = inLen - count - 1; j >= 1; j--) {
					//bin in reversed order
					b |= (sbyte)@in[inOff + count + j] << j;
				}
				@out[pos] = (byte)b;
			}
			else {
				int b = (sbyte)@in[inOff + count];
				for (int j = 7; j >= 1; j--) {
					//bin in reversed order
					b |= (sbyte)@in[inOff + count + j] << j;
				}
				@out[pos] = (byte)b;
			}
			count += 8;
			pos++;
		}
	}

	internal static void GenerateRandomByteArray(byte[] res, int size, int weight, IXof digest) {
		byte[] buf = new byte[4];
		int rand_pos;
		for (int i = weight - 1; i >= 0; i--) {
			digest.Output(buf, 0, 4);
			long temp = ((long)Pack.LittleEndianToInt(buf, 0)) & 0xFFFFFFFFL;
			temp = temp * (size - i) >> 32;
			rand_pos = (int)temp;
			rand_pos += i;
			if (CheckBit(res, rand_pos) != 0) {
				rand_pos = i;
			}
			SetBit(res, rand_pos);
		}
	}

	protected static int CheckBit(byte[] tmp, int position) {
		int index = position / 8;
		int pos = position % 8;
		return (((sbyte)tmp[index] >>> (pos)) & 0x01);
	}

	protected static void SetBit(byte[] tmp, int position) {
		int index = position / 8;
		int pos = position % 8;
		tmp[index] = unchecked((byte)(tmp[index] | ((long)(1L << (int)((long)pos)))));
	}
}
