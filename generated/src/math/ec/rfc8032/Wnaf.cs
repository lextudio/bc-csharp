namespace Org.BouncyCastle.Math.EC.Rfc8032;

using Org.BouncyCastle.Sharpen;

internal abstract partial class Wnaf {
	internal static void GetSignedVar(int[] n, int width, byte[] ws) {
		//        assert 2 <= width && width <= 8;
		int[] t = new int[n.Length * 2];
		{
			int c = n[n.Length - 1] >> 31;
			int i = n.Length;
			int tPos = t.Length;
			while (--i >= 0) {
				int next = n[i];
				t[--tPos] = (next >>> 16) | (c << 16);
				t[--tPos] = c = next;
			}
		}
		int lead = 32 - width;
		int j = 0;
		int carry = 0;
		for (int i = 0; i < t.Length; ++i, j -= 16) {
			int word = t[i];
			while (j < 16) {
				int word16 = word >>> j;
				// TODO Consider trailing-zeros approach from bc-csharp
				int bit = word16 & 1;
				if (bit == carry) {
					++j;
					continue;
				}
				int digit = (word16 | 1) << lead;
				carry = digit >>> 31;
				ws[(i << 4) + j] = (byte)(digit >> lead);
				j += width;
			}
		}
		//        assert carry == n[n.length - 1] >>> 31;
	}
}
