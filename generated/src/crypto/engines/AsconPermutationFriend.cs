namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using IsapDigest = Org.BouncyCastle.Crypto.Digests.IsapDigest;
using Longs = Org.BouncyCastle.Utilities.Longs;

public partial class AsconPermutationFriend {
	public static AsconPermutationFriend.AsconPermutation GetAsconPermutation(IsapDigest.Friend friend) {
		if (null == friend) {
			throw new System.ArgumentNullException(null, "This method is only for use by ISAPDigest or Ascon Digest");
		}
		return new AsconPermutationFriend.AsconPermutation();
	}

	public partial class AsconPermutation {
		internal AsconPermutation() {
		}

		public long x0;

		public long x1;

		public long x2;

		public long x3;

		public long x4;

		public virtual void Round(long C) {
			x2 ^= C;
			long x0x4 = x0 ^ x4;
			//long x0x2c = x0 ^ x2;
			long x1x2c = x1 ^ x2;
			long x1orx2c = x1 | x2;
			long t0 = x3 ^ x1orx2c ^ x0 ^ (x1 & x0x4);
			//long t1 = x0x4 ^ x2 ^ x3 ^ (x1x2c & (x1 ^ x3));
			long t1 = x0x4 ^ (x1orx2c | x3) ^ (x1 & x2 & x3);
			long t2 = x1x2c ^ (x4 & (~x3));
			//x4 ^ (x3 & x4);
			//long t3 = x0 ^ x1x2c ^ ((~x0) & (x3 ^ x4));
			long t3 = (x0 | (x3 ^ x4)) ^ x1x2c;
			//long t4 = x1 ^ x3 ^ x4 ^ (x0x4 & x1);
			long t4 = x3 ^ (x1 | x4) ^ (x0 & x1);
			x0 = t0 ^ Longs.RotateRight(t0, 19) ^ Longs.RotateRight(t0, 28);
			x1 = t1 ^ Longs.RotateRight(t1, 39) ^ Longs.RotateRight(t1, 61);
			x2 = ~(t2 ^ Longs.RotateRight(t2, 1) ^ Longs.RotateRight(t2, 6));
			x3 = t3 ^ Longs.RotateRight(t3, 10) ^ Longs.RotateRight(t3, 17);
			x4 = t4 ^ Longs.RotateRight(t4, 7) ^ Longs.RotateRight(t4, 41);
		}

		public virtual void P(int nr) {
			if (nr == 12) {
				Round(0xf0L);
				Round(0xe1L);
				Round(0xd2L);
				Round(0xc3L);
			}
			if (nr >= 8) {
				Round(0xb4L);
				Round(0xa5L);
			}
			Round(0x96L);
			Round(0x87L);
			Round(0x78L);
			Round(0x69L);
			Round(0x5aL);
			Round(0x4bL);
		}

		public virtual void Set(long x0, long x1, long x2, long x3, long x4) {
			this.x0 = x0;
			this.x1 = x1;
			this.x2 = x2;
			this.x3 = x3;
			this.x4 = x4;
		}
	}
}
